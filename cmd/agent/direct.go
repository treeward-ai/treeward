package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/treeward-ai/treeward/internal/enroll"
	"github.com/treeward-ai/treeward/internal/runtime"
	"github.com/treeward-ai/treeward/internal/types"
)

const (
	defaultControlPlaneAPIURL = "https://api.treeward.ai"
	defaultAgentCredFile      = "/var/lib/treeward-agent/credentials.json"
)

// EnrollResult is printed as JSON when `treeward-agent enroll --json` is used.
type EnrollResult struct {
	OK               bool   `json:"ok"`
	APIURL           string `json:"apiUrl"`
	ConnectorID      string `json:"connectorId,omitempty"`
	ClusterID        string `json:"clusterId"`
	ExpiresAt        string `json:"expiresAt,omitempty"`
	TreeKeyAlg       string `json:"treeKeyAlg,omitempty"`
	TreePubKeySHA256 string `json:"treePubKeySha256,omitempty"`
	StateFile        string `json:"stateFile"`
	EnvFile          string `json:"envFile,omitempty"`
}

func runEnrollSubcommand(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("treeward-agent enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)

	apiURL := fs.String("api", env("TREEWARD_API_URL", defaultControlPlaneAPIURL), "Treeward control-plane URL")
	token := fs.String("token", os.Getenv("TREEWARD_ENROLL_TOKEN"), "Fleet bootstrap (twc_...) or enrollment (twe_...) token")
	tokenStdin := fs.Bool("token-stdin", false, "Read enrollment token from stdin")
	cluster := fs.String("cluster", os.Getenv("TREEWARD_CLUSTER"), "Cluster/host identifier (defaults to node-name or hostname)")
	nodeName := fs.String("node-name", os.Getenv("NODE_NAME"), "Optional node identifier override written to --env-file")
	pubKeySHA := fs.String("pubkey-sha256", os.Getenv("TREEWARD_TREE_PUBKEY_SHA256"), "Expected 64-hex SHA-256 fingerprint of tenant tree signing public key")
	treePubKey := fs.String("tree-pubkey", os.Getenv("TREEWARD_TREE_PUBKEY"), "Explicit PEM or hex tree signing public key")
	tofu := fs.Bool("trust-on-first-use", false, "Trust the control plane's advertised treePubKey on first enrollment without a pre-shared fingerprint")
	stateFile := fs.String("state-file", env("TREEWARD_CREDENTIAL_FILE", defaultAgentCredFile), "Path to write enrolled agent credentials JSON (mode 0600)")
	envFile := fs.String("env-file", "", "Optional systemd EnvironmentFile path to write (e.g. /etc/treeward/agent.env)")
	runtimeKind := fs.String("runtime", env("TREEWARD_RUNTIME", "shirudo"), "Runtime backend written to --env-file (shirudo|stub|mock)")
	rollout := fs.String("rollout", os.Getenv("TREEWARD_ROLLOUT"), "Optional rollout ring (e.g. canary) written to --env-file")
	recipe := fs.String("recipe", os.Getenv("TREEWARD_RECIPE"), "Optional recipe label written to --env-file")
	labelsRaw := fs.String("labels", os.Getenv("TREEWARD_LABELS"), "Optional comma-separated k=v node labels written to --env-file")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON summary to stdout")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cleanAPI := strings.TrimRight(strings.TrimSpace(*apiURL), "/")
	if cleanAPI == "" {
		return errors.New("--api (or TREEWARD_API_URL) is required")
	}

	enrollTok := strings.TrimSpace(*token)
	if *tokenStdin {
		raw, err := io.ReadAll(io.LimitReader(stdin, 8192))
		if err != nil {
			return fmt.Errorf("read token from stdin: %w", err)
		}
		enrollTok = strings.TrimSpace(string(raw))
	}
	if enrollTok == "" {
		return errors.New("enrollment token is required (pass --token, --token-stdin, or TREEWARD_ENROLL_TOKEN)")
	}

	cleanStateFile := strings.TrimSpace(*stateFile)
	if cleanStateFile == "" {
		return errors.New("--state-file cannot be empty")
	}

	resolvedCluster := strings.TrimSpace(*cluster)
	if resolvedCluster == "" {
		resolvedCluster = strings.TrimSpace(*nodeName)
	}
	if resolvedCluster == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			resolvedCluster = strings.TrimSpace(h)
		} else {
			resolvedCluster = "default"
		}
	}

	parsedLabels, err := parseCommaLabels(*labelsRaw)
	if err != nil {
		return err
	}

	resp, err := enroll.Enroll(httpClient, cleanAPI, enrollTok, resolvedCluster)
	if err != nil {
		return fmt.Errorf("enroll against %s: %w", cleanAPI, err)
	}

	candidateKey := strings.TrimSpace(resp.TreePubKey)
	candidateAlg := strings.TrimSpace(resp.TreeKeyAlg)
	if candidateKey == "" {
		if desired, derr := enroll.FetchDesired(httpClient, cleanAPI, resp.Token); derr == nil {
			candidateKey = strings.TrimSpace(desired.TreePubKey)
			if candidateAlg == "" {
				candidateAlg = strings.TrimSpace(desired.TreeKeyAlg)
			}
		}
	}

	verifyEnv := strings.TrimSpace(os.Getenv("TREEWARD_VERIFY_TREE"))
	explicitDisable := verifyEnv == "0" || strings.EqualFold(verifyEnv, "false")
	requireVerify := !explicitDisable && (strings.EqualFold(strings.TrimSpace(*runtimeKind), "shirudo") || verifyEnv == "1" || strings.EqualFold(verifyEnv, "true"))

	verifiedKey, verifiedSHA, warn, err := enroll.VerifyTreePubKey(
		candidateKey,
		*treePubKey,
		*pubKeySHA,
		*tofu,
		requireVerify,
	)
	if err != nil {
		return err
	}
	if warn != "" {
		fmt.Fprintln(stderr, warn)
	}

	creds := enroll.PersistedCredentials{
		APIURL:           cleanAPI,
		ConnectorID:      resp.ConnectorID,
		ClusterID:        resp.ClusterID,
		Token:            resp.Token,
		ExpiresAt:        resp.ExpiresAt,
		TreePubKey:       verifiedKey,
		TreeKeyAlg:       candidateAlg,
		TreePubKeySHA256: verifiedSHA,
	}
	if creds.ClusterID == "" {
		creds.ClusterID = resolvedCluster
	}
	if err := enroll.SaveCredentials(cleanStateFile, creds); err != nil {
		return fmt.Errorf("save credentials: %w", err)
	}

	cleanEnvFile := strings.TrimSpace(*envFile)
	if cleanEnvFile != "" {
		rendered := enroll.RenderAgentEnvFile(enroll.AgentEnvConfig{
			APIURL:           cleanAPI,
			CredentialFile:   cleanStateFile,
			TreePubKey:       verifiedKey,
			TreePubKeySHA256: verifiedSHA,
			Runtime:          strings.TrimSpace(*runtimeKind),
			NodeName:         strings.TrimSpace(*nodeName),
			ClusterName:      creds.ClusterID,
			Rollout:          strings.TrimSpace(*rollout),
			Recipe:           strings.TrimSpace(*recipe),
			Labels:           parsedLabels,
			UpatchDir:        os.Getenv("SHIRUDO_UPATCH_DIR"),
			StateDir:         os.Getenv("SHIRUDO_STATE_DIR"),
			ShirudoBin:       os.Getenv("SHIRUDO_RUNTIME_BIN"),
		})
		if err := enroll.WriteFileAtomic0600(cleanEnvFile, []byte(rendered)); err != nil {
			return fmt.Errorf("write env file %q: %w", cleanEnvFile, err)
		}
	}

	result := EnrollResult{
		OK:               true,
		APIURL:           cleanAPI,
		ConnectorID:      resp.ConnectorID,
		ClusterID:        creds.ClusterID,
		ExpiresAt:        resp.ExpiresAt,
		TreeKeyAlg:       candidateAlg,
		TreePubKeySHA256: verifiedSHA,
		StateFile:        cleanStateFile,
		EnvFile:          cleanEnvFile,
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	}

	fmt.Fprintf(stdout, "Enrolled with %s\n", result.APIURL)
	fmt.Fprintf(stdout, "  cluster:          %s\n", result.ClusterID)
	if result.ConnectorID != "" {
		fmt.Fprintf(stdout, "  connector_id:     %s\n", result.ConnectorID)
	}
	if result.ExpiresAt != "" {
		fmt.Fprintf(stdout, "  token_expires_at: %s\n", result.ExpiresAt)
	}
	if result.TreePubKeySHA256 != "" {
		fmt.Fprintf(stdout, "  tree_pubkey_sha:  %s\n", result.TreePubKeySHA256)
	}
	fmt.Fprintf(stdout, "  credentials_file: %s\n", result.StateFile)
	if result.EnvFile != "" {
		fmt.Fprintf(stdout, "  agent_env_file:   %s\n", result.EnvFile)
	}
	return nil
}

func parseCommaLabels(raw string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("invalid label %q (expected key=value)", entry)
		}
		k := strings.TrimSpace(entry[:eq])
		v := strings.TrimSpace(entry[eq+1:])
		if k == "" {
			return nil, fmt.Errorf("invalid label %q (empty key)", entry)
		}
		out[k] = v
	}
	return out, nil
}

func defaultClusterName(nodes []types.Node) string {
	if v := strings.TrimSpace(os.Getenv("TREEWARD_CLUSTER")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("NODE_NAME")); v != "" {
		return v
	}
	if len(nodes) > 0 {
		if strings.TrimSpace(nodes[0].Hostname) != "" {
			return strings.TrimSpace(nodes[0].Hostname)
		}
		if strings.TrimSpace(nodes[0].ID) != "" {
			return strings.TrimSpace(nodes[0].ID)
		}
	}
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	return "default"
}

func callWithAuthRetry[T any](mgr *enroll.Manager, fn func(apiURL, token, clusterID string) (T, error)) (T, error) {
	apiURL := mgr.APIURL()
	tok, cid := mgr.Snapshot()
	out, err := fn(apiURL, tok, cid)
	if err != nil && enroll.IsUnauthorized(err) {
		if rerr := mgr.RecoverUnauthorized(tok); rerr != nil {
			return out, fmt.Errorf("%w (auth recovery failed: %v)", err, rerr)
		}
		tok, cid = mgr.Snapshot()
		return fn(apiURL, tok, cid)
	}
	return out, err
}

func getCPDesired(apiURL, token string) (types.DesiredState, error) {
	return enroll.FetchDesired(httpClient, apiURL, token)
}

func getCPActiveAttest(apiURL, token string) (*types.PendingAttest, error) {
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(apiURL, "/")+"/v1/attest/active", nil)
	if err != nil {
		return nil, err
	}
	setBearerAuth(req, token)
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	data, err := readBodyBounded(res.Body, maxResponseBodyBytes)
	if err != nil {
		return nil, err
	}
	if res.StatusCode >= 300 {
		return nil, &enroll.HTTPError{Code: res.StatusCode, Body: string(data)}
	}
	var p types.PendingAttest
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func postCPJSON(url, token string, body any) error {
	if err := postJSON(url, token, body); err != nil {
		var he *httpError
		if errors.As(err, &he) {
			return &enroll.HTTPError{Code: he.code, Body: he.body}
		}
		return err
	}
	return nil
}

func filterNodesForCampaign(nodes []types.Node, scopedNames []string) []types.Node {
	if len(scopedNames) == 0 {
		return nodes
	}
	allowed := make(map[string]struct{}, len(scopedNames))
	for _, s := range scopedNames {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}
	var matched []types.Node
	for _, n := range nodes {
		if _, ok := allowed[n.ID]; ok {
			matched = append(matched, n)
			continue
		}
		if n.Hostname != "" {
			if _, ok := allowed[n.Hostname]; ok {
				matched = append(matched, n)
			}
		}
	}
	return matched
}

// runDirectReconcileOnce executes one poll-apply-report-attest cycle directly against treeward-cp / treeward-api.
func runDirectReconcileOnce(
	rt runtime.Runtime,
	mgr *enroll.Manager,
	treePubKey string,
	lastVerifiedSeq int64,
	lastAttest string,
	nodes []types.Node,
) ([]types.Node, int64, string) {
	if err := mgr.MaybeRefresh(); err != nil {
		log.Printf("token refresh: %v", err)
	}

	var loaded map[string][]string
	var applyErrs map[string][]string

	desired, err := callWithAuthRetry(mgr, func(apiURL, tok, _ string) (types.DesiredState, error) {
		return getCPDesired(apiURL, tok)
	})
	if err != nil {
		log.Printf("desired: %v", err)
	} else {
		var aerr error
		loaded, applyErrs, lastVerifiedSeq, aerr = applyDesiredState(rt, treePubKey, lastVerifiedSeq, desired, nodes)
		if aerr != nil {
			log.Printf("%v", aerr)
		} else {
			for id, digests := range loaded {
				log.Printf("node=%s loaded=%v", id, digests)
			}
		}
	}

	freshNodes, err := rt.Inventory()
	if err != nil {
		log.Printf("inventory: %v", err)
		return nodes, lastVerifiedSeq, lastAttest
	}
	nodes = freshNodes

	_, cid := mgr.Snapshot()
	invNodes := make([]types.Node, 0, len(nodes))
	reports := make([]types.AgentReport, 0, len(nodes))
	for i := range nodes {
		n := nodes[i]
		digests := n.Loaded
		if loaded != nil {
			if d, ok := loaded[n.ID]; ok {
				digests = d
			}
		}
		n.Loaded = digests
		n.ClusterID = cid
		hits := types.CloneShieldHits(n.ShieldHits)
		n.ShieldHits = hits
		nodes[i] = n
		invNodes = append(invNodes, n)

		rep := types.AgentReport{
			Node:       n,
			Loaded:     digests,
			ShieldHits: types.CloneShieldHits(hits),
		}
		if applyErrs != nil {
			rep.Errors = applyErrs[n.ID]
		}
		reports = append(reports, rep)
	}

	if len(invNodes) > 0 {
		_, err := callWithAuthRetry(mgr, func(apiURL, tok, clusterID string) (struct{}, error) {
			return struct{}{}, postCPJSON(strings.TrimRight(apiURL, "/")+"/v1/inventory", tok, types.InventoryUpsert{
				ClusterID: clusterID,
				Nodes:     invNodes,
			})
		})
		if err != nil {
			log.Printf("inventory upsert: %v", err)
		}

		_, err = callWithAuthRetry(mgr, func(apiURL, tok, _ string) (struct{}, error) {
			return struct{}{}, postCPJSON(strings.TrimRight(apiURL, "/")+"/v1/agents/report", tok, reports)
		})
		if err != nil {
			log.Printf("agent report: %v", err)
		}
	}

	pending, err := callWithAuthRetry(mgr, func(apiURL, tok, _ string) (*types.PendingAttest, error) {
		return getCPActiveAttest(apiURL, tok)
	})
	if err != nil {
		log.Printf("attest poll: %v", err)
		return nodes, lastVerifiedSeq, lastAttest
	}
	if pending != nil && pending.ID != lastAttest {
		targetNodes := filterNodesForCampaign(nodes, pending.Nodes)
		if len(targetNodes) == 0 {
			lastAttest = pending.ID
			return nodes, lastVerifiedSeq, lastAttest
		}
		loadedForAttest := map[string][]string{}
		for _, n := range targetNodes {
			loadedForAttest[n.ID] = append([]string{}, n.Loaded...)
		}
		quotes, err := rt.Attest(pending.Nonce, targetNodes, loadedForAttest)
		if err != nil {
			log.Printf("attest: %v", err)
		} else {
			_, err = callWithAuthRetry(mgr, func(apiURL, tok, _ string) (struct{}, error) {
				url := strings.TrimRight(apiURL, "/") + "/v1/attest/campaigns/" + pending.ID + "/results"
				return struct{}{}, postCPJSON(url, tok, quotes)
			})
			if err != nil {
				log.Printf("attest submit: %v", err)
			} else {
				log.Printf("attest submitted campaign=%s nodes=%d", pending.ID, len(quotes))
				lastAttest = pending.ID
			}
		}
	}

	return nodes, lastVerifiedSeq, lastAttest
}

func bootstrapPubKeyFromConnector(connector string, tokSrc tokenSource, expectedSHA string, maxAttempts int) (string, error) {
	delay := time.Second
	var lastErr error
	for i := 0; i < maxAttempts; i++ {
		tok, err := tokSrc.Token()
		if err == nil {
			desired, derr := getDesired(connector, tok)
			if derr == nil {
				verifiedKey, _, _, verr := enroll.VerifyTreePubKey(desired.TreePubKey, "", expectedSHA, false, true)
				if verr != nil {
					return "", verr
				}
				return verifiedKey, nil
			}
			lastErr = derr
		} else {
			lastErr = err
		}
		if i+1 < maxAttempts {
			time.Sleep(delay)
			if delay < 5*time.Second {
				delay *= 2
			}
		}
	}
	return "", fmt.Errorf("fetch treePubKey matching sha256 %s from %s: %w", expectedSHA, connector, lastErr)
}

func runDirectAgent(kind, apiURL, stateFile string) {
	var rt runtime.Runtime
	var err error
	if !strings.EqualFold(strings.TrimSpace(kind), "shirudo") {
		rt, err = runtime.New(kind)
		if err != nil {
			log.Fatalf("runtime: %v", err)
		}
	}

	var initialNodes []types.Node
	if rt != nil {
		initialNodes, _ = rt.Inventory()
	}
	clusterName := defaultClusterName(initialNodes)

	mgr := enroll.NewManager(enroll.Config{
		APIURL:      apiURL,
		EnrollToken: os.Getenv("TREEWARD_ENROLL_TOKEN"),
		PinnedToken: os.Getenv("TREEWARD_CONNECTOR_TOKEN"),
		ClusterName: clusterName,
		CredFile:    stateFile,
		Client:      httpClient,
	})
	if err := mgr.Bootstrap(30); err != nil {
		log.Fatalf("direct enroll bootstrap: %v", err)
	}

	if rt == nil {
		rt = runtime.NewShirudo(
			runtime.WithConnectorURL(mgr.APIURL()),
			runtime.WithTokenFunc(mgr.Token),
		)
	}

	rawPubKey := strings.TrimSpace(os.Getenv("TREEWARD_TREE_PUBKEY"))
	rawPubSHA := strings.TrimSpace(os.Getenv("TREEWARD_TREE_PUBKEY_SHA256"))
	if rawPubKey == "" {
		persistedPub, persistedSHA := mgr.PersistedTreePubKey()
		if persistedPub != "" {
			if rawPubSHA != "" {
				verifiedKey, _, _, verr := enroll.VerifyTreePubKey(persistedPub, "", rawPubSHA, false, true)
				if verr != nil {
					log.Fatalf("persisted treePubKey failed sha256 check: %v", verr)
				}
				rawPubKey = verifiedKey
			} else {
				rawPubKey = persistedPub
			}
		} else if persistedSHA != "" && rawPubSHA == "" {
			rawPubSHA = persistedSHA
		}
	}
	if rawPubKey == "" && rawPubSHA != "" {
		desired, derr := callWithAuthRetry(mgr, func(u, tok, _ string) (types.DesiredState, error) {
			return getCPDesired(u, tok)
		})
		if derr != nil {
			log.Fatalf("fetch desired treePubKey: %v", derr)
		}
		verifiedKey, verifiedSHA, _, verr := enroll.VerifyTreePubKey(desired.TreePubKey, "", rawPubSHA, false, true)
		if verr != nil {
			log.Fatalf("tree verify config: %v", verr)
		}
		rawPubKey = verifiedKey
		_ = mgr.SetTreePubKey(verifiedKey, desired.TreeKeyAlg, verifiedSHA)
	}

	treePubKey, verifyWarning, err := resolveTreeVerifyConfig(kind, os.Getenv("TREEWARD_VERIFY_TREE"), rawPubKey)
	if err != nil {
		log.Fatalf("tree verify config: %v", err)
	}
	if verifyWarning != "" {
		log.Printf("%s", verifyWarning)
	}

	nodes, err := rt.Inventory()
	if err != nil {
		log.Fatalf("inventory: %v", err)
	}
	_, cid := mgr.Snapshot()
	log.Printf("agent starting mode=direct runtime=%s cluster=%s nodes=%d verify_tree=%v state_file=%v → %s",
		kind, cid, len(nodes), treePubKey != "", stateFile != "", mgr.APIURL())

	interval := 3 * time.Second
	var lastAttest string
	var lastVerifiedSeq int64
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		nodes, lastVerifiedSeq, lastAttest = runDirectReconcileOnce(rt, mgr, treePubKey, lastVerifiedSeq, lastAttest, nodes)
		<-t.C
	}
}
