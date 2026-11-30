package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/treeward-ai/treeward/internal/enroll"
	"github.com/treeward-ai/treeward/internal/signer"
	"github.com/treeward-ai/treeward/internal/types"
)

func generateAgentP256Key(t *testing.T) (*ecdsa.PrivateKey, string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	fp, err := signer.PublicKeyFingerprintSHA256(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pubPEM, fp
}

func TestAgentEnrollSubcommandPinsVerifiedKeyAndWritesEnv(t *testing.T) {
	_, pubPEM, fp := generateAgentP256Key(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/connectors/enroll":
			var req types.EnrollRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.BootstrapToken != "twe_enroll_secret" {
				http.Error(w, `{"error":"invalid_enroll_token"}`, http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(types.EnrollResponse{
				ConnectorID:      "conn-abc",
				ClusterID:        req.ClusterName,
				Token:            "ctok_enrolled_1",
				ExpiresAt:        "2026-12-29T00:00:00Z",
				TreePubKey:       pubPEM,
				TreeKeyAlg:       "EC_SIGN_P256_SHA256",
				TreePubKeySHA256: fp,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	stateFile := filepath.Join(dir, "credentials.json")
	envFile := filepath.Join(dir, "agent.env")

	// 1. Wrong fingerprint must fail closed and leave no state/env files behind.
	wrongFP := strings.Repeat("0", 64)
	var outBuf, errBuf bytes.Buffer
	err := runEnrollSubcommand(
		[]string{
			"--api", srv.URL,
			"--token", "twe_enroll_secret",
			"--cluster", "vm-01",
			"--pubkey-sha256", wrongFP,
			"--state-file", stateFile,
			"--env-file", envFile,
		},
		strings.NewReader(""),
		&outBuf,
		&errBuf,
	)
	if err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected fingerprint mismatch error, got %v", err)
	}
	if _, statErr := os.Stat(stateFile); !os.IsNotExist(statErr) {
		t.Fatalf("stateFile must not be created on failed verification")
	}

	// 2. Shirudo runtime without fingerprint or --trust-on-first-use fails closed and prints server fingerprint.
	err = runEnrollSubcommand(
		[]string{
			"--api", srv.URL,
			"--token", "twe_enroll_secret",
			"--state-file", stateFile,
			"--runtime", "shirudo",
		},
		strings.NewReader(""),
		&outBuf,
		&errBuf,
	)
	if err == nil || !strings.Contains(err.Error(), fp) {
		t.Fatalf("expected error surfacing fingerprint %s, got %v", fp, err)
	}

	// 3. Valid enrollment via --token-stdin + --pubkey-sha256 writes credentials.json and agent.env.
	outBuf.Reset()
	errBuf.Reset()
	err = runEnrollSubcommand(
		[]string{
			"--api", srv.URL,
			"--token-stdin",
			"--cluster", "vm-01",
			"--node-name", "vm-01",
			"--pubkey-sha256", fp,
			"--state-file", stateFile,
			"--env-file", envFile,
			"--rollout", "canary",
			"--labels", "env=prod,tier=edge",
			"--json",
		},
		strings.NewReader("twe_enroll_secret\n"),
		&outBuf,
		&errBuf,
	)
	if err != nil {
		t.Fatalf("runEnrollSubcommand: %v (stderr=%s)", err, errBuf.String())
	}

	var res EnrollResult
	if err := json.Unmarshal(outBuf.Bytes(), &res); err != nil {
		t.Fatalf("decode EnrollResult: %v (%s)", err, outBuf.String())
	}
	if !res.OK || res.ClusterID != "vm-01" || res.TreePubKeySHA256 != fp {
		t.Fatalf("unexpected EnrollResult: %+v", res)
	}

	diskCreds, err := enroll.LoadCredentials(stateFile)
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if diskCreds.Token != "ctok_enrolled_1" || diskCreds.TreePubKey != pubPEM {
		t.Fatalf("unexpected diskCreds: %+v", diskCreds)
	}

	envBytes, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatalf("read envFile: %v", err)
	}
	envContent := string(envBytes)
	for _, wantSub := range []string{
		"TREEWARD_API_URL=" + srv.URL,
		"TREEWARD_CREDENTIAL_FILE=" + stateFile,
		"TREEWARD_TREE_PUBKEY='-----BEGIN PUBLIC KEY-----\\n",
		"TREEWARD_TREE_PUBKEY_SHA256=" + fp,
		"TREEWARD_ROLLOUT=canary",
		"TREEWARD_LABELS=env=prod,tier=edge",
	} {
		if !strings.Contains(envContent, wantSub) {
			t.Fatalf("envFile missing %q:\n%s", wantSub, envContent)
		}
	}
}

type attestSpyRuntime struct {
	spyRuntime
	attestQuotes []types.AttestResult
}

func (a *attestSpyRuntime) Attest(nonce string, nodes []types.Node, loaded map[string][]string) ([]types.AttestResult, error) {
	out := make([]types.AttestResult, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, types.AttestResult{
			NodeID: n.ID,
			Nonce:  nonce,
			Quote:  `{"boot_id":"b1","nonce":"` + nonce + `","pcrs":[0,7]}`,
			Pass:   true,
		})
	}
	a.attestQuotes = out
	return out, nil
}

func TestDirectReconcileEndToEndWith401RecoveryAndScopedAttest(t *testing.T) {
	priv, pubPEM, _ := generateAgentP256Key(t)

	op := types.TreeOp{
		Seq:       1,
		Op:        "add",
		Digest:    "cve-shield@sha256:" + strings.Repeat("a", 64),
		Selector:  map[string]string{"env": "prod"},
		BindingID: "bind-1",
		At:        time.Date(2026, 11, 29, 18, 0, 0, 0, time.UTC),
	}
	payload, err := signer.CanonicalTreePayload(op)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	op.Signature = base64.StdEncoding.EncodeToString(sig)

	var activeToken atomic.Value
	activeToken.Store("ctok_v1")

	var invCalls, reportCalls, attestSubmitCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/connectors/enroll" {
			activeToken.Store("ctok_v2")
			_ = json.NewEncoder(w).Encode(types.EnrollResponse{
				ConnectorID: "conn-2",
				ClusterID:   "vm-prod-01",
				Token:       "ctok_v2",
				ExpiresAt:   "2026-12-30T00:00:00Z",
			})
			return
		}
		wantTok := "Bearer " + activeToken.Load().(string)
		if r.Header.Get("Authorization") != wantTok {
			http.Error(w, `{"error":"unauthorized_connector"}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/desired":
			_ = json.NewEncoder(w).Encode(types.DesiredState{
				TreeSeq:    1,
				TreePubKey: pubPEM,
				TreeKeyAlg: "EC_SIGN_P256_SHA256",
				Ops:        []types.TreeOp{op},
				Nodes:      map[string][]string{"vm-prod-01": {"tampered-ignored"}},
			})
		case "/v1/inventory":
			invCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"upserted": 1})
		case "/v1/agents/report":
			reportCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"reported": 1})
		case "/v1/attest/active":
			_ = json.NewEncoder(w).Encode(types.PendingAttest{
				ID:    "camp-42",
				Nonce: "deadbeef01020304",
				Nodes: []string{"vm-prod-01"},
			})
		case "/v1/attest/campaigns/camp-42/results":
			attestSubmitCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "camp-42", "status": "complete"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	credFile := filepath.Join(t.TempDir(), "credentials.json")
	if err := enroll.SaveCredentials(credFile, enroll.PersistedCredentials{
		APIURL:    srv.URL,
		ClusterID: "vm-prod-01",
		Token:     "ctok_stale",
		ExpiresAt: "2026-12-20T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}

	mgr := enroll.NewManager(enroll.Config{
		APIURL:      srv.URL,
		EnrollToken: "twc_reusable_fleet",
		ClusterName: "vm-prod-01",
		CredFile:    credFile,
		Client:      httpClient,
	})
	if err := mgr.Bootstrap(1); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	nodes := []types.Node{{
		ID:       "vm-prod-01",
		Hostname: "vm-prod-01",
		Labels:   map[string]string{"env": "prod"},
	}}
	rt := &attestSpyRuntime{spyRuntime: spyRuntime{nodes: nodes}}

	gotNodes, seq, lastAttest := runDirectReconcileOnce(rt, mgr, pubPEM, 0, "", nodes)
	if seq != 1 || lastAttest != "camp-42" {
		t.Fatalf("seq=%d lastAttest=%q, want 1, camp-42", seq, lastAttest)
	}
	if !reflect.DeepEqual(gotNodes[0].Loaded, []string{op.Digest}) {
		t.Fatalf("loaded = %v, want [%s]", gotNodes[0].Loaded, op.Digest)
	}
	if invCalls.Load() != 1 || reportCalls.Load() != 1 || attestSubmitCalls.Load() != 1 {
		t.Fatalf("calls inv=%d report=%d attest=%d, want 1,1,1", invCalls.Load(), reportCalls.Load(), attestSubmitCalls.Load())
	}
}

func TestBootstrapPubKeyFromConnectorVerifiesSHA256(t *testing.T) {
	_, pubPEM, fp := generateAgentP256Key(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(types.DesiredState{
			TreeSeq:    0,
			TreePubKey: pubPEM,
		})
	}))
	defer srv.Close()

	got, err := bootstrapPubKeyFromConnector(srv.URL, tokenSource{}, fp, 1)
	if err != nil || got != pubPEM {
		t.Fatalf("bootstrapPubKeyFromConnector: got=%v err=%v", got == pubPEM, err)
	}
	if _, err := bootstrapPubKeyFromConnector(srv.URL, tokenSource{}, strings.Repeat("f", 64), 1); err == nil {
		t.Fatal("expected error for mismatched TREEWARD_TREE_PUBKEY_SHA256")
	}
}
