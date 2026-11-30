package enroll

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/treeward-ai/treeward/internal/signer"
	"github.com/treeward-ai/treeward/internal/types"
)

func generateTestP256PEM(t *testing.T) (string, string) {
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
	return pubPEM, fp
}

func TestPublicKeyFingerprintStableAcrossEscaping(t *testing.T) {
	pubPEM, fp := generateTestP256PEM(t)
	escaped := signer.FormatEnvPublicKey(pubPEM)
	if strings.Contains(escaped, "\n") {
		t.Fatalf("expected single-line escaped PEM, got %q", escaped)
	}
	fpEscaped, err := signer.PublicKeyFingerprintSHA256(escaped)
	if err != nil {
		t.Fatalf("fingerprint of escaped PEM: %v", err)
	}
	if fpEscaped != fp {
		t.Fatalf("fingerprint mismatch: %s vs %s", fpEscaped, fp)
	}
}

func TestVerifyTreePubKeyPinningModes(t *testing.T) {
	pubPEM, fp := generateTestP256PEM(t)
	otherPEM, _ := generateTestP256PEM(t)

	// 1. Fingerprint match pins candidate key cleanly.
	gotKey, gotFP, warn, err := VerifyTreePubKey(pubPEM, "", "sha256:"+strings.ToUpper(fp), false, true)
	if err != nil || warn != "" || gotKey != pubPEM || gotFP != fp {
		t.Fatalf("fingerprint match failed: key=%v fp=%q warn=%q err=%v", gotKey == pubPEM, gotFP, warn, err)
	}

	// 2. Fingerprint mismatch fails closed.
	if _, _, _, err := VerifyTreePubKey(otherPEM, "", fp, false, true); err == nil {
		t.Fatal("expected error on fingerprint mismatch")
	}

	// 3. Shirudo/required verification without fingerprint or TOFU fails closed and surfaces fingerprint.
	if _, _, _, err := VerifyTreePubKey(pubPEM, "", "", false, true); err == nil || !strings.Contains(err.Error(), fp) {
		t.Fatalf("expected error containing server fingerprint %s, got %v", fp, err)
	}

	// 4. Explicit TOFU succeeds with warning.
	gotKey, gotFP, warn, err = VerifyTreePubKey(pubPEM, "", "", true, true)
	if err != nil || gotKey != pubPEM || gotFP != fp || !strings.Contains(warn, "WARNING") {
		t.Fatalf("TOFU failed: key=%v fp=%q warn=%q err=%v", gotKey == pubPEM, gotFP, warn, err)
	}
}

func TestManagerBootstrapPersistRefreshAndDiskReload(t *testing.T) {
	pubPEM, fp := generateTestP256PEM(t)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	var enrollCalls atomic.Int32
	var refreshCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/connectors/enroll":
			n := enrollCalls.Add(1)
			var req types.EnrollRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.BootstrapToken != "twe_once_123" || n > 1 {
				http.Error(w, `{"error":"invalid_enroll_token"}`, http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(types.EnrollResponse{
				ConnectorID:      "conn-1",
				ClusterID:        req.ClusterName,
				Token:            "ctok_initial",
				ExpiresAt:        now.Add(24 * time.Hour).Format(time.RFC3339),
				TreePubKey:       pubPEM,
				TreeKeyAlg:       "EC_SIGN_P256_SHA256",
				TreePubKeySHA256: fp,
			})
		case "/v1/connectors/refresh":
			refreshCalls.Add(1)
			if r.Header.Get("Authorization") != "Bearer ctok_initial" {
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(types.EnrollResponse{
				ConnectorID: "conn-1",
				ClusterID:   "vm-prod-01",
				Token:       "ctok_refreshed",
				ExpiresAt:   now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	credPath := filepath.Join(t.TempDir(), "credentials.json")

	// First boot with one-time enroll token: enrolls and persists credentials.json.
	m1 := NewManager(Config{
		APIURL:      srv.URL,
		EnrollToken: "twe_once_123",
		ClusterName: "vm-prod-01",
		CredFile:    credPath,
		RefreshLead: 2 * time.Hour,
		NowFn:       func() time.Time { return now },
	})
	if err := m1.Bootstrap(2); err != nil {
		t.Fatalf("m1 Bootstrap: %v", err)
	}
	tok, cid := m1.Snapshot()
	if tok != "ctok_initial" || cid != "vm-prod-01" {
		t.Fatalf("snapshot = (%q, %q), want (ctok_initial, vm-prod-01)", tok, cid)
	}
	gotPub, gotSHA := m1.PersistedTreePubKey()
	if gotPub != pubPEM || gotSHA != fp {
		t.Fatalf("persisted pubkey mismatch: sha=%q want=%q", gotSHA, fp)
	}

	// Restart WITHOUT EnrollToken (simulating systemd boot after one-time enroll)
	// when within the refresh window -> loads from disk and proactively refreshes!
	later := now.Add(23 * time.Hour)
	m2 := NewManager(Config{
		APIURL:      srv.URL,
		ClusterName: "vm-prod-01",
		CredFile:    credPath,
		RefreshLead: 2 * time.Hour,
		NowFn:       func() time.Time { return later },
	})
	if err := m2.Bootstrap(1); err != nil {
		t.Fatalf("m2 Bootstrap from disk: %v", err)
	}
	tok2, _ := m2.Snapshot()
	if tok2 != "ctok_refreshed" {
		t.Fatalf("expected refreshed token ctok_refreshed, got %q", tok2)
	}
	if enrollCalls.Load() != 1 || refreshCalls.Load() != 1 {
		t.Fatalf("calls enroll=%d refresh=%d, want 1, 1", enrollCalls.Load(), refreshCalls.Load())
	}

	// Verify rotated token was persisted back to disk.
	disk, err := LoadCredentials(credPath)
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if disk.Token != "ctok_refreshed" || disk.TreePubKey != pubPEM {
		t.Fatalf("disk creds = %+v", disk)
	}

	// External `treeward-agent enroll` updates credentials.json on disk -> RecoverUnauthorized picks it up!
	disk.Token = "ctok_external_reenroll"
	disk.ExpiresAt = later.Add(30 * 24 * time.Hour).Format(time.RFC3339)
	if err := SaveCredentials(credPath, *disk); err != nil {
		t.Fatalf("SaveCredentials: %v", err)
	}
	if err := m2.RecoverUnauthorized("ctok_refreshed"); err != nil {
		t.Fatalf("RecoverUnauthorized from updated disk file: %v", err)
	}
	tok3, _ := m2.Snapshot()
	if tok3 != "ctok_external_reenroll" {
		t.Fatalf("tok3 = %q, want ctok_external_reenroll", tok3)
	}
	if info, err := os.Stat(credPath); err != nil {
		t.Fatalf("stat credPath: %v", err)
	} else if info.Mode().Perm()&0o077 != 0 {
		t.Logf("note: file mode %o (expected 0600 on unix)", info.Mode().Perm())
	}
}
