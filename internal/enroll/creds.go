package enroll

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/treeward-ai/treeward/internal/signer"
	"github.com/treeward-ai/treeward/internal/types"
)

const (
	maxResponseBodyBytes = 4 << 20 // 4 MiB
	defaultRefreshLead   = 7 * 24 * time.Hour
)

// HTTPError represents a non-2xx HTTP response from the control plane.
type HTTPError struct {
	Code int
	Body string
}

func (e *HTTPError) Error() string {
	if strings.TrimSpace(e.Body) != "" {
		return strings.TrimSpace(e.Body)
	}
	return fmt.Sprintf("HTTP %d", e.Code)
}

// IsUnauthorized reports whether err is an HTTP 401 response.
func IsUnauthorized(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Code == http.StatusUnauthorized
}

// IsAuthRejected reports whether err is an HTTP 401 or 403 response.
func IsAuthRejected(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && (he.Code == http.StatusUnauthorized || he.Code == http.StatusForbidden)
}

// IsNotFoundOrMethodNotAllowed reports whether an endpoint is unsupported on an older API server.
func IsNotFoundOrMethodNotAllowed(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && (he.Code == http.StatusNotFound || he.Code == http.StatusMethodNotAllowed)
}

// PersistedCredentials stores an enrolled agent/connector credential on disk (mode 0600).
type PersistedCredentials struct {
	APIURL           string `json:"apiUrl"`
	ConnectorID      string `json:"connectorId,omitempty"`
	ClusterID        string `json:"clusterId"`
	Token            string `json:"token"`
	ExpiresAt        string `json:"expiresAt,omitempty"`
	TreePubKey       string `json:"treePubKey,omitempty"`
	TreeKeyAlg       string `json:"treeKeyAlg,omitempty"`
	TreePubKeySHA256 string `json:"treePubKeySha256,omitempty"`
	UpdatedAt        string `json:"updatedAt"`
}

// LoadCredentials reads and validates a persisted credential file.
func LoadCredentials(path string) (*PersistedCredentials, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var creds PersistedCredentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, fmt.Errorf("parse credentials file %q: %w", path, err)
	}
	creds.APIURL = strings.TrimRight(strings.TrimSpace(creds.APIURL), "/")
	creds.Token = strings.TrimSpace(creds.Token)
	creds.ClusterID = strings.TrimSpace(creds.ClusterID)
	creds.ExpiresAt = strings.TrimSpace(creds.ExpiresAt)
	creds.TreePubKey = strings.TrimSpace(creds.TreePubKey)
	creds.TreePubKeySHA256 = strings.TrimSpace(creds.TreePubKeySHA256)
	if creds.Token == "" {
		return nil, fmt.Errorf("credentials file %q has an empty token", path)
	}
	return &creds, nil
}

// SaveCredentials atomically writes creds as mode 0600 JSON, creating parent directories with 0700.
func SaveCredentials(path string, creds PersistedCredentials) error {
	if creds.UpdatedAt == "" {
		creds.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	creds.APIURL = strings.TrimRight(strings.TrimSpace(creds.APIURL), "/")
	encoded, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal credentials: %w", err)
	}
	encoded = append(encoded, '\n')
	return WriteFileAtomic0600(path, encoded)
}

// WriteFileAtomic0600 writes data to path atomically with 0600 permissions.
func WriteFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create dir %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".treeward-cred-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename %q -> %q: %w", tmpName, path, err)
	}
	_ = os.Chmod(path, 0o600)
	return nil
}

// Enroll exchanges a fleet or enrollment bootstrap token for a connector credential.
func Enroll(client *http.Client, apiURL, bootstrapToken, clusterName string) (types.EnrollResponse, error) {
	var resp types.EnrollResponse
	err := doJSON(client, http.MethodPost, strings.TrimRight(apiURL, "/")+"/v1/connectors/enroll", "", types.EnrollRequest{
		BootstrapToken: bootstrapToken,
		ClusterName:    clusterName,
	}, &resp)
	return resp, err
}

// Refresh exchanges a currently valid connector token for a newly rotated connector token.
func Refresh(client *http.Client, apiURL, currentToken string) (types.EnrollResponse, error) {
	var resp types.EnrollResponse
	err := doJSON(client, http.MethodPost, strings.TrimRight(apiURL, "/")+"/v1/connectors/refresh", currentToken, map[string]any{}, &resp)
	return resp, err
}

// FetchDesired fetches GET /v1/desired using a connector bearer token.
func FetchDesired(client *http.Client, apiURL, token string) (types.DesiredState, error) {
	var out types.DesiredState
	err := doJSON(client, http.MethodGet, strings.TrimRight(apiURL, "/")+"/v1/desired", token, nil, &out)
	return out, err
}

func doJSON(client *http.Client, method, url, bearer string, body any, out any) error {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBodyBytes+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > maxResponseBodyBytes {
		return fmt.Errorf("response body exceeds %d byte limit", maxResponseBodyBytes)
	}
	if res.StatusCode >= 300 {
		return &HTTPError{Code: res.StatusCode, Body: string(data)}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// VerifyTreePubKey resolves and validates a control-plane tree signing public key
// against an explicit key (pinnedPubKey), an expected SHA-256 fingerprint (expectedSHA256),
// or explicit trust-on-first-use (allowTOFU).
func VerifyTreePubKey(candidatePubKey, pinnedPubKey, expectedSHA256 string, allowTOFU, requireVerification bool) (pubKey, fpSHA256, warning string, err error) {
	candidatePubKey = strings.TrimSpace(candidatePubKey)
	pinnedPubKey = strings.TrimSpace(pinnedPubKey)
	expectedSHA256 = strings.TrimSpace(expectedSHA256)

	var normExpected string
	if expectedSHA256 != "" {
		normExpected, err = signer.NormalizeFingerprintSHA256(expectedSHA256)
		if err != nil {
			return "", "", "", err
		}
	}

	if pinnedPubKey != "" {
		fp, ferr := signer.PublicKeyFingerprintSHA256(pinnedPubKey)
		if ferr != nil {
			return "", "", "", fmt.Errorf("invalid pinned tree public key: %w", ferr)
		}
		if normExpected != "" && subtle.ConstantTimeCompare([]byte(fp), []byte(normExpected)) != 1 {
			return "", "", "", fmt.Errorf("pinned tree public key sha256 %s does not match expected %s", fp, normExpected)
		}
		if candidatePubKey != "" {
			candFP, cerr := signer.PublicKeyFingerprintSHA256(candidatePubKey)
			if cerr != nil {
				return "", "", "", fmt.Errorf("control plane advertised invalid treePubKey: %w", cerr)
			}
			if subtle.ConstantTimeCompare([]byte(candFP), []byte(fp)) != 1 {
				return "", "", "", fmt.Errorf("control plane treePubKey sha256 %s does not match pinned key %s", candFP, fp)
			}
		}
		return pinnedPubKey, fp, "", nil
	}

	if normExpected != "" {
		if candidatePubKey == "" {
			return "", "", "", fmt.Errorf("expected treePubKey sha256 %s, but control plane did not advertise a treePubKey", normExpected)
		}
		candFP, cerr := signer.PublicKeyFingerprintSHA256(candidatePubKey)
		if cerr != nil {
			return "", "", "", fmt.Errorf("control plane advertised invalid treePubKey: %w", cerr)
		}
		if subtle.ConstantTimeCompare([]byte(candFP), []byte(normExpected)) != 1 {
			return "", "", "", fmt.Errorf("treePubKey fingerprint mismatch: control plane advertised %s, expected %s", candFP, normExpected)
		}
		return candidatePubKey, candFP, "", nil
	}

	if candidatePubKey != "" {
		candFP, cerr := signer.PublicKeyFingerprintSHA256(candidatePubKey)
		if cerr != nil {
			if requireVerification {
				return "", "", "", fmt.Errorf("control plane advertised invalid treePubKey: %w", cerr)
			}
			return "", "", fmt.Sprintf("WARNING: ignoring invalid unpinned treePubKey from control plane: %v", cerr), nil
		}
		if allowTOFU {
			warn := fmt.Sprintf("WARNING: pinning control plane treePubKey via trust-on-first-use (sha256=%s); pass --pubkey-sha256 %s to verify out-of-band", candFP, candFP)
			return candidatePubKey, candFP, warn, nil
		}
		if requireVerification {
			return "", "", "", fmt.Errorf("tree verification requires --pubkey-sha256 <64-hex> or --tree-pubkey (control plane presented sha256=%s; verify this fingerprint in the Treeward console or pass --trust-on-first-use)", candFP)
		}
		return "", candFP, "", nil
	}

	if requireVerification {
		return "", "", "", errors.New("tree verification is required, but no treePubKey was provided or advertised by the control plane")
	}
	return "", "", "", nil
}

type flightCall struct {
	done chan struct{}
	err  error
}

// Config configures a credential Manager.
type Config struct {
	APIURL      string
	EnrollToken string
	PinnedToken string
	ClusterName string
	CredFile    string
	RefreshLead time.Duration
	Client      *http.Client
	EnrollFn    func(apiURL, enrollToken, cluster string) (types.EnrollResponse, error)
	RefreshFn   func(apiURL, currentToken string) (types.EnrollResponse, error)
	NowFn       func() time.Time
	SleepFn     func(time.Duration)
}

// Manager manages enrolled connector/agent bearer credentials, optional disk
// persistence, proactive TTL refresh, and coalesced 401 re-enrollment.
type Manager struct {
	mu             sync.Mutex
	apiURL         string
	enrollToken    string
	pinnedToken    string
	cluster        string
	credFile       string
	refreshLead    time.Duration
	token          string
	connectorID    string
	clusterID      string
	expiresAt      time.Time
	treePubKey     string
	treeKeyAlg     string
	treePubKeySHA  string
	lastAttempt    time.Time
	backoff        time.Duration
	enrollRejected bool
	flight         *flightCall
	enrollFn       func(apiURL, enrollToken, cluster string) (types.EnrollResponse, error)
	refreshFn      func(apiURL, currentToken string) (types.EnrollResponse, error)
	nowFn          func() time.Time
	sleepFn        func(time.Duration)
}

// NewManager creates a new credential Manager.
func NewManager(cfg Config) *Manager {
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	enrollFn := cfg.EnrollFn
	if enrollFn == nil {
		enrollFn = func(apiURL, enrollToken, cluster string) (types.EnrollResponse, error) {
			return Enroll(client, apiURL, enrollToken, cluster)
		}
	}
	refreshFn := cfg.RefreshFn
	if refreshFn == nil {
		refreshFn = func(apiURL, currentToken string) (types.EnrollResponse, error) {
			return Refresh(client, apiURL, currentToken)
		}
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	sleepFn := cfg.SleepFn
	if sleepFn == nil {
		sleepFn = time.Sleep
	}
	lead := cfg.RefreshLead
	if lead <= 0 {
		lead = defaultRefreshLead
	}
	return &Manager{
		apiURL:      strings.TrimRight(strings.TrimSpace(cfg.APIURL), "/"),
		enrollToken: strings.TrimSpace(cfg.EnrollToken),
		pinnedToken: strings.TrimSpace(cfg.PinnedToken),
		cluster:     strings.TrimSpace(cfg.ClusterName),
		credFile:    strings.TrimSpace(cfg.CredFile),
		refreshLead: lead,
		enrollFn:    enrollFn,
		refreshFn:   refreshFn,
		nowFn:       nowFn,
		sleepFn:     sleepFn,
	}
}

// Snapshot returns the active bearer token and resolved cluster ID.
func (m *Manager) Snapshot() (token, clusterID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.token, m.clusterID
}

// Token satisfies runtime.WithTokenFunc.
func (m *Manager) Token() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.token == "" {
		return "", errors.New("no active connector token")
	}
	return m.token, nil
}

// APIURL returns the configured control-plane base URL.
func (m *Manager) APIURL() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.apiURL
}

// PersistedTreePubKey returns any treePubKey stored during enrollment or loaded from CredFile.
func (m *Manager) PersistedTreePubKey() (pubKey, sha256Hex string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.treePubKey, m.treePubKeySHA
}

// SetTreePubKey records a verified treePubKey and persists it if CredFile is configured.
func (m *Manager) SetTreePubKey(pubKey, alg, sha256Hex string) error {
	m.mu.Lock()
	m.treePubKey = strings.TrimSpace(pubKey)
	if alg != "" {
		m.treeKeyAlg = alg
	}
	if sha256Hex != "" {
		m.treePubKeySHA = sha256Hex
	}
	snap := m.persistedLocked()
	path := m.credFile
	m.mu.Unlock()
	if path != "" && snap.Token != "" {
		return SaveCredentials(path, snap)
	}
	return nil
}

func (m *Manager) persistedLocked() PersistedCredentials {
	var exp string
	if !m.expiresAt.IsZero() {
		exp = m.expiresAt.UTC().Format(time.RFC3339)
	}
	return PersistedCredentials{
		APIURL:           m.apiURL,
		ConnectorID:      m.connectorID,
		ClusterID:        m.clusterID,
		Token:            m.token,
		ExpiresAt:        exp,
		TreePubKey:       m.treePubKey,
		TreeKeyAlg:       m.treeKeyAlg,
		TreePubKeySHA256: m.treePubKeySHA,
		UpdatedAt:        m.nowFn().UTC().Format(time.RFC3339),
	}
}

func parseOptionalTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t
	}
	return time.Time{}
}

// Bootstrap initializes credentials from CredFile, PinnedToken, or EnrollToken.
func (m *Manager) Bootstrap(maxAttempts int) error {
	now := m.nowFn()
	if m.credFile != "" {
		if disk, err := LoadCredentials(m.credFile); err == nil {
			exp := parseOptionalTime(disk.ExpiresAt)
			urlMatches := m.apiURL == "" || disk.APIURL == "" || strings.EqualFold(m.apiURL, disk.APIURL)
			if urlMatches && (exp.IsZero() || exp.After(now)) {
				m.mu.Lock()
				if m.apiURL == "" && disk.APIURL != "" {
					m.apiURL = disk.APIURL
				}
				m.token = disk.Token
				m.connectorID = disk.ConnectorID
				m.clusterID = disk.ClusterID
				if m.clusterID == "" {
					m.clusterID = m.cluster
				}
				m.expiresAt = exp
				m.treePubKey = disk.TreePubKey
				m.treeKeyAlg = disk.TreeKeyAlg
				m.treePubKeySHA = disk.TreePubKeySHA256
				m.mu.Unlock()
				_ = m.MaybeRefresh()
				return nil
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			log.Printf("enroll: ignoring unreadable credential file %q: %v", m.credFile, err)
		}
	}

	if m.apiURL == "" {
		return errors.New("TREEWARD_API_URL is required")
	}

	if m.pinnedToken != "" {
		m.mu.Lock()
		m.token = m.pinnedToken
		m.clusterID = m.cluster
		m.mu.Unlock()
		return nil
	}

	if m.enrollToken == "" {
		if m.credFile != "" {
			return fmt.Errorf("no valid credentials in %q and TREEWARD_ENROLL_TOKEN is not set (run 'treeward-agent enroll' first)", m.credFile)
		}
		return errors.New("TREEWARD_ENROLL_TOKEN is required")
	}

	return m.enrollWithRetry(maxAttempts)
}

func (m *Manager) enrollWithRetry(maxAttempts int) error {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	delay := time.Second
	for i := 0; i < maxAttempts; i++ {
		resp, err := m.enrollFn(m.apiURL, m.enrollToken, m.cluster)
		if err == nil {
			if err := m.applyEnrollResponse(resp); err != nil {
				log.Printf("enroll: failed to persist credentials: %v", err)
			}
			return nil
		}
		if IsAuthRejected(err) {
			m.mu.Lock()
			m.enrollRejected = true
			m.mu.Unlock()
			return fmt.Errorf("enroll token rejected: %w", err)
		}
		if i+1 < maxAttempts {
			log.Printf("enroll retry %d/%d: %v", i+1, maxAttempts, err)
			m.sleepFn(delay)
			if delay < 10*time.Second {
				delay *= 2
				if delay > 10*time.Second {
					delay = 10 * time.Second
				}
			}
		}
	}
	return errors.New("enroll failed after retries")
}

func (m *Manager) applyEnrollResponse(resp types.EnrollResponse) error {
	m.mu.Lock()
	m.token = strings.TrimSpace(resp.Token)
	if resp.ConnectorID != "" {
		m.connectorID = resp.ConnectorID
	}
	if resp.ClusterID != "" {
		m.clusterID = resp.ClusterID
	} else if m.clusterID == "" {
		m.clusterID = m.cluster
	}
	if exp := parseOptionalTime(resp.ExpiresAt); !exp.IsZero() {
		m.expiresAt = exp
	}
	if m.treePubKey == "" && strings.TrimSpace(resp.TreePubKey) != "" {
		m.treePubKey = strings.TrimSpace(resp.TreePubKey)
		m.treeKeyAlg = strings.TrimSpace(resp.TreeKeyAlg)
		m.treePubKeySHA = strings.TrimSpace(resp.TreePubKeySHA256)
	}
	m.backoff = 0
	m.enrollRejected = false
	snap := m.persistedLocked()
	path := m.credFile
	m.mu.Unlock()

	if path != "" && snap.Token != "" {
		return SaveCredentials(path, snap)
	}
	return nil
}

// MaybeRefresh proactively rotates the connector token via POST /v1/connectors/refresh
// when its expiration is within RefreshLead.
func (m *Manager) MaybeRefresh() error {
	m.mu.Lock()
	if m.token == "" || m.expiresAt.IsZero() || m.flight != nil {
		m.mu.Unlock()
		return nil
	}
	now := m.nowFn()
	remaining := m.expiresAt.Sub(now)
	if remaining > m.refreshLead || remaining <= 0 {
		m.mu.Unlock()
		return nil
	}
	if !m.lastAttempt.IsZero() && m.backoff > 0 && now.Sub(m.lastAttempt) < m.backoff {
		m.mu.Unlock()
		return nil
	}
	m.lastAttempt = now
	tok := m.token
	apiURL := m.apiURL
	flight := &flightCall{done: make(chan struct{})}
	m.flight = flight
	m.mu.Unlock()

	resp, err := m.refreshFn(apiURL, tok)
	if err == nil && strings.TrimSpace(resp.Token) != "" {
		_ = m.applyEnrollResponse(resp)
		m.mu.Lock()
		flight.err = nil
		m.flight = nil
		close(flight.done)
		m.mu.Unlock()
		return nil
	}

	m.mu.Lock()
	if IsNotFoundOrMethodNotAllowed(err) {
		// Older API server without /v1/connectors/refresh: disable proactive refresh until expiry.
		m.backoff = 24 * time.Hour
		flight.err = nil
	} else {
		if m.backoff == 0 {
			m.backoff = time.Minute
		} else if m.backoff < 30*time.Minute {
			m.backoff *= 2
		}
		flight.err = err
	}
	m.flight = nil
	close(flight.done)
	m.mu.Unlock()
	return flight.err
}

// RecoverUnauthorized handles HTTP 401 responses by reloading updated disk
// credentials or re-enrolling with EnrollToken when available.
func (m *Manager) RecoverUnauthorized(failedToken string) error {
	m.mu.Lock()
	if failedToken != "" && m.token != "" && m.token != failedToken {
		m.mu.Unlock()
		return nil
	}
	if m.flight != nil {
		flight := m.flight
		m.mu.Unlock()
		<-flight.done
		return flight.err
	}

	now := m.nowFn()
	credFile := m.credFile
	m.mu.Unlock()

	// Check if an operator ran `treeward-agent enroll` and updated CredFile on disk.
	if credFile != "" {
		if disk, err := LoadCredentials(credFile); err == nil {
			exp := parseOptionalTime(disk.ExpiresAt)
			if disk.Token != "" && disk.Token != failedToken && (exp.IsZero() || exp.After(now)) {
				m.mu.Lock()
				m.token = disk.Token
				if disk.ConnectorID != "" {
					m.connectorID = disk.ConnectorID
				}
				if disk.ClusterID != "" {
					m.clusterID = disk.ClusterID
				}
				m.expiresAt = exp
				m.backoff = 0
				m.enrollRejected = false
				m.mu.Unlock()
				return nil
			}
		}
	}

	m.mu.Lock()
	if m.flight != nil {
		flight := m.flight
		m.mu.Unlock()
		<-flight.done
		return flight.err
	}
	if m.enrollToken == "" {
		m.mu.Unlock()
		return errors.New("connector token unauthorized and no TREEWARD_ENROLL_TOKEN available to re-enroll")
	}
	if m.enrollRejected {
		m.mu.Unlock()
		return errors.New("re-enroll halted: enroll token rejected")
	}
	if !m.lastAttempt.IsZero() && m.backoff > 0 && now.Sub(m.lastAttempt) < m.backoff {
		rem := (m.backoff - now.Sub(m.lastAttempt)).Round(time.Millisecond)
		m.mu.Unlock()
		return fmt.Errorf("re-enroll backed off (%s remaining)", rem)
	}

	m.lastAttempt = now
	flight := &flightCall{done: make(chan struct{})}
	m.flight = flight
	apiURL := m.apiURL
	enrollToken := m.enrollToken
	cluster := m.cluster
	enrollFn := m.enrollFn
	m.mu.Unlock()

	resp, err := enrollFn(apiURL, enrollToken, cluster)
	var retErr error
	if err != nil {
		m.mu.Lock()
		if IsAuthRejected(err) {
			m.enrollRejected = true
			retErr = fmt.Errorf("re-enroll halted: enroll token rejected: %w", err)
		} else {
			if m.backoff == 0 {
				m.backoff = time.Second
			} else {
				m.backoff *= 2
				if m.backoff > 30*time.Second {
					m.backoff = 30 * time.Second
				}
			}
			retErr = err
		}
		flight.err = retErr
		m.flight = nil
		close(flight.done)
		m.mu.Unlock()
		return retErr
	}

	if perr := m.applyEnrollResponse(resp); perr != nil {
		log.Printf("enroll: failed to persist re-enrolled credentials: %v", perr)
	}
	m.mu.Lock()
	flight.err = nil
	m.flight = nil
	close(flight.done)
	m.mu.Unlock()
	return nil
}

// AgentEnvConfig describes the systemd EnvironmentFile rendered by `treeward-agent enroll --env-file`.
type AgentEnvConfig struct {
	APIURL           string
	CredentialFile   string
	TreePubKey       string
	TreePubKeySHA256 string
	Runtime          string
	NodeName         string
	ClusterName      string
	Rollout          string
	Recipe           string
	Labels           map[string]string
	UpatchDir        string
	StateDir         string
	ShirudoBin       string
}

// RenderAgentEnvFile renders a clean systemd-compatible /etc/treeward/agent.env file.
func RenderAgentEnvFile(cfg AgentEnvConfig) string {
	var b strings.Builder
	b.WriteString("# Generated by treeward-agent enroll (mode 0600).\n")
	writeEnvLine(&b, "TREEWARD_API_URL", strings.TrimRight(strings.TrimSpace(cfg.APIURL), "/"))
	writeEnvLine(&b, "TREEWARD_CREDENTIAL_FILE", strings.TrimSpace(cfg.CredentialFile))
	if strings.TrimSpace(cfg.Runtime) != "" {
		writeEnvLine(&b, "TREEWARD_RUNTIME", strings.TrimSpace(cfg.Runtime))
	}
	if strings.TrimSpace(cfg.TreePubKey) != "" {
		writeEnvLine(&b, "TREEWARD_TREE_PUBKEY", signer.FormatEnvPublicKey(cfg.TreePubKey))
	}
	if strings.TrimSpace(cfg.TreePubKeySHA256) != "" {
		writeEnvLine(&b, "TREEWARD_TREE_PUBKEY_SHA256", strings.TrimSpace(cfg.TreePubKeySHA256))
	}
	if strings.TrimSpace(cfg.NodeName) != "" {
		writeEnvLine(&b, "NODE_NAME", strings.TrimSpace(cfg.NodeName))
	}
	if strings.TrimSpace(cfg.ClusterName) != "" {
		writeEnvLine(&b, "TREEWARD_CLUSTER", strings.TrimSpace(cfg.ClusterName))
	}
	if strings.TrimSpace(cfg.Rollout) != "" {
		writeEnvLine(&b, "TREEWARD_ROLLOUT", strings.TrimSpace(cfg.Rollout))
	}
	if strings.TrimSpace(cfg.Recipe) != "" {
		writeEnvLine(&b, "TREEWARD_RECIPE", strings.TrimSpace(cfg.Recipe))
	}
	if len(cfg.Labels) > 0 {
		keys := make([]string, 0, len(cfg.Labels))
		for k := range cfg.Labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%s", k, cfg.Labels[k]))
		}
		writeEnvLine(&b, "TREEWARD_LABELS", strings.Join(parts, ","))
	}
	if strings.TrimSpace(cfg.UpatchDir) != "" {
		writeEnvLine(&b, "SHIRUDO_UPATCH_DIR", strings.TrimSpace(cfg.UpatchDir))
	}
	if strings.TrimSpace(cfg.StateDir) != "" {
		writeEnvLine(&b, "SHIRUDO_STATE_DIR", strings.TrimSpace(cfg.StateDir))
	}
	if strings.TrimSpace(cfg.ShirudoBin) != "" {
		writeEnvLine(&b, "SHIRUDO_RUNTIME_BIN", strings.TrimSpace(cfg.ShirudoBin))
	}
	return b.String()
}

func writeEnvLine(b *strings.Builder, key, val string) {
	if val == "" {
		return
	}
	// Strip control chars so caller-supplied values cannot inject extra env lines.
	clean := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == 0 {
			return -1
		}
		return r
	}, val)
	if strings.ContainsAny(clean, " \t\"'$#\\") && !strings.Contains(clean, "'") {
		fmt.Fprintf(b, "%s='%s'\n", key, clean)
		return
	}
	if strings.ContainsAny(clean, " \t\"'$#\\") {
		escaped := strings.ReplaceAll(clean, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		fmt.Fprintf(b, "%s=\"%s\"\n", key, escaped)
		return
	}
	fmt.Fprintf(b, "%s=%s\n", key, clean)
}
