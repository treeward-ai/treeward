package runtime

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/treeward-ai/treeward/internal/types"
)

var (
	upatchNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	hexNonceRe    = regexp.MustCompile(`^[0-9a-fA-F]{16,128}$`)
	sha256HexRe   = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	labelNameRe   = regexp.MustCompile(`^[A-Za-z0-9]([-_.A-Za-z0-9]{0,61}[A-Za-z0-9])?$`)
	labelValueRe  = regexp.MustCompile(`^[A-Za-z0-9]([-_.A-Za-z0-9]{0,61}[A-Za-z0-9])?$`)
	labelPrefixRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

// DefaultShirudoBin is the default path to the shirudo-runtime CLI.
const DefaultShirudoBin = "/usr/local/bin/shirudo-runtime"

// DefaultShirudoStateDir is the default directory for persisting Treeward-owned upatch state.
const DefaultShirudoStateDir = "/var/lib/treeward-agent"

// DefaultShirudoFallbackHitsPath is checked when SHIRUDO_HITS_PATH is unset and
// <stateDir>/shield_hits.json is absent.
const DefaultShirudoFallbackHitsPath = "/run/shirudo/hits.json"

const (
	ownedStateFilename        = "owned.json"
	defaultShieldHitsFilename = "shield_hits.json"
	upatchFileSuffix          = ".upatch"
	unloadDirectiveSuffix     = ".unload.upatch"
	defaultDownloadTimeout    = 60 * time.Second
	maxUpatchDownloadBytes    = 16 << 20 // 16 MiB
	maxHitsFileBytes          = 1 << 20  // 1 MiB
	maxHitDetailRunes         = 240
	maxHitCounterValue        = 1_000_000_000
	maxTrackedHitUpatches     = 64
)

// UpatchSpec is a parsed desired upatch entry of the form "<name>@sha256:<64-hex>".
type UpatchSpec struct {
	Name   string
	SHA256 string // lowercase 64-hex
}

// ParseDesiredUpatch parses a desired upatch entry of the form "<name>@sha256:<64-hex>".
// Legacy plain digests (without '@') and malformed entries are rejected.
func ParseDesiredUpatch(entry string) (UpatchSpec, error) {
	idx := strings.IndexByte(entry, '@')
	if idx < 0 {
		return UpatchSpec{}, fmt.Errorf("invalid desired upatch %q: expected <name>@sha256:<64-hex>", entry)
	}
	name := entry[:idx]
	rest := entry[idx+1:]
	if err := validateUpatchName(name); err != nil {
		return UpatchSpec{}, fmt.Errorf("invalid desired upatch %q: %w", entry, err)
	}
	if !strings.HasPrefix(rest, "sha256:") {
		return UpatchSpec{}, fmt.Errorf("invalid desired upatch %q: missing sha256: prefix", entry)
	}
	digest := strings.TrimPrefix(rest, "sha256:")
	if !sha256HexRe.MatchString(digest) {
		return UpatchSpec{}, fmt.Errorf("invalid desired upatch %q: sha256 must be 64 hex chars", entry)
	}
	return UpatchSpec{
		Name:   name,
		SHA256: strings.ToLower(digest),
	}, nil
}

// ShirudoAssets represents the assets section of `shirudo-runtime status --json`.
type ShirudoAssets struct {
	Root     string `json:"root,omitempty"`
	Eventlog bool   `json:"eventlog,omitempty"`
}

// ShirudoStatus represents the JSON output of `shirudo-runtime status --json`.
type ShirudoStatus struct {
	Status         string                         `json:"status"`
	UpatchesLoaded []string                       `json:"upatches_loaded"`
	UpatchHits     map[string]types.ShieldHitStat `json:"upatch_hits,omitempty"`
	TPM            any                            `json:"tpm,omitempty"`
	Assets         *ShirudoAssets                 `json:"assets,omitempty"`
	Kernel         string                         `json:"kernel,omitempty"`
	Arch           string                         `json:"arch,omitempty"`
	Hostname       string                         `json:"hostname,omitempty"`
}

func (s *ShirudoStatus) UnmarshalJSON(data []byte) error {
	type rawStatus struct {
		Status         string          `json:"status"`
		UpatchesLoaded json.RawMessage `json:"upatches_loaded"`
		ShieldHits     json.RawMessage `json:"shield_hits,omitempty"`
		UpatchHits     json.RawMessage `json:"upatch_hits,omitempty"`
		TPM            any             `json:"tpm,omitempty"`
		Assets         *ShirudoAssets  `json:"assets,omitempty"`
		Kernel         string          `json:"kernel,omitempty"`
		Arch           string          `json:"arch,omitempty"`
		Hostname       string          `json:"hostname,omitempty"`
	}
	var raw rawStatus
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	s.Status = raw.Status
	s.TPM = raw.TPM
	s.Assets = raw.Assets
	s.Kernel = raw.Kernel
	s.Arch = raw.Arch
	s.Hostname = raw.Hostname
	s.UpatchesLoaded = nil
	s.UpatchHits = nil

	hits := map[string]types.ShieldHitStat{}
	for _, extra := range []json.RawMessage{raw.UpatchHits, raw.ShieldHits} {
		if len(extra) == 0 || string(extra) == "null" {
			continue
		}
		if parsed, err := parseShieldHitsBytes(extra); err == nil {
			for k, v := range parsed {
				hits[k] = mergeShieldHitStat(hits[k], v)
			}
		}
	}

	if len(raw.UpatchesLoaded) == 0 || string(raw.UpatchesLoaded) == "null" {
		if len(hits) > 0 {
			s.UpatchHits = hits
		}
		return nil
	}
	var names []string
	if err := json.Unmarshal(raw.UpatchesLoaded, &names); err == nil {
		s.UpatchesLoaded = names
		if len(hits) > 0 {
			s.UpatchHits = hits
		}
		return nil
	}
	var objs []struct {
		Name               string          `json:"name"`
		Blocked            *int64          `json:"blocked,omitempty"`
		Denied             *int64          `json:"denied,omitempty"`
		Hits               *int64          `json:"hits,omitempty"`
		Events             json.RawMessage `json:"events,omitempty"`
		LastBlockedAt      string          `json:"lastBlockedAt,omitempty"`
		LastBlockedAtSnake string          `json:"last_blocked_at,omitempty"`
		LastDetail         string          `json:"lastDetail,omitempty"`
		LastDetailSnake    string          `json:"last_detail,omitempty"`
	}
	if err := json.Unmarshal(raw.UpatchesLoaded, &objs); err != nil {
		return err
	}
	s.UpatchesLoaded = make([]string, 0, len(objs))
	for _, o := range objs {
		if o.Name == "" {
			continue
		}
		s.UpatchesLoaded = append(s.UpatchesLoaded, o.Name)
		cleanName, ok := normalizeUpatchHitName(o.Name)
		if !ok {
			continue
		}
		count, hasCount := pickStatusHitCount(o.Blocked, o.Denied, o.Hits, o.Events)
		lastAt := firstNonEmpty(o.LastBlockedAt, o.LastBlockedAtSnake)
		lastDetail := sanitizeHitDetail(firstNonEmpty(o.LastDetail, o.LastDetailSnake))
		if !hasCount && lastAt == "" && lastDetail == "" {
			continue
		}
		if len(hits) >= maxTrackedHitUpatches {
			if _, exists := hits[cleanName]; !exists {
				continue
			}
		}
		stat := types.ShieldHitStat{
			Blocked:       clampHitCount(count),
			LastBlockedAt: sanitizeHitTimestamp(lastAt),
			LastDetail:    lastDetail,
		}
		hits[cleanName] = mergeShieldHitStat(hits[cleanName], stat)
	}
	if len(hits) > 0 {
		s.UpatchHits = hits
	}
	return nil
}

// ShirudoOption configures a ShirudoRuntime instance.
type ShirudoOption func(*ShirudoRuntime)

// WithShirudoBin overrides the path to the shirudo-runtime binary.
func WithShirudoBin(bin string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		if bin != "" {
			s.bin = bin
		}
	}
}

// WithNodeID overrides the node ID reported by Inventory and matched in Apply.
func WithNodeID(id string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		if id != "" {
			s.nodeID = id
		}
	}
}

// WithHostname overrides the hostname reported by Inventory.
func WithHostname(hostname string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		if hostname != "" {
			s.hostname = hostname
		}
	}
}

// WithUpatchDir sets a base directory prepended to relative upatch paths on load
// and used to resolve signed unload directives (<upatchDir>/<name>.unload.upatch).
func WithUpatchDir(dir string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		s.upatchDir = dir
	}
}

// WithStateDir sets the directory used to persist Treeward-owned upatch state (owned.json).
func WithStateDir(dir string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		s.stateDir = dir
	}
}

// WithRollout sets the treeward.ai/rollout label value (e.g. "canary") reported by Inventory.
func WithRollout(rollout string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		s.rollout = strings.TrimSpace(rollout)
	}
}

// WithLabels merges validated extra node labels into those reported by Inventory.
// Malformed entries and reserved/runtime-authoritative keys are logged once and skipped.
func WithLabels(labels map[string]string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		if s.extraLabels == nil {
			s.extraLabels = map[string]string{}
		}
		if len(labels) == 0 {
			return
		}
		keys := make([]string, 0, len(labels))
		for k := range labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := labels[k]
			if err := validateExtraLabel(k, v); err != nil {
				log.Printf("shirudo: skipping label %q=%q in WithLabels: %v", k, v, err)
				continue
			}
			s.extraLabels[k] = v
		}
	}
}

// WithRecipe sets (or clears when empty) the treeward.ai/recipe label reported by Inventory.
func WithRecipe(recipe string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		if s.extraLabels == nil {
			s.extraLabels = map[string]string{}
		}
		trimmed := strings.TrimSpace(recipe)
		if trimmed == "" {
			delete(s.extraLabels, types.LabelRecipe)
			return
		}
		if err := validateLabelValue(trimmed); err != nil {
			log.Printf("shirudo: ignoring invalid recipe %q in WithRecipe: %v", recipe, err)
			return
		}
		s.extraLabels[types.LabelRecipe] = trimmed
	}
}

// WithConnectorURL sets the base URL used to download upatch payloads and unload directives.
func WithConnectorURL(url string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		s.connectorURL = strings.TrimRight(strings.TrimSpace(url), "/")
	}
}

// WithLocalToken sets the bearer token used when authenticating to the connector.
func WithLocalToken(token string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		s.localToken = token
	}
}

// WithLocalTokenFile sets a file path re-read on each request for the bearer
// token (e.g. a rotated Kubernetes projected ServiceAccount token).
func WithLocalTokenFile(path string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		s.localTokenFile = strings.TrimSpace(path)
	}
}

// WithTokenFunc sets a dynamic bearer token resolver invoked on each upatch
// download (e.g. enrolled/rotated direct control-plane connector credentials).
func WithTokenFunc(fn func() (string, error)) ShirudoOption {
	return func(s *ShirudoRuntime) {
		s.tokenFn = fn
	}
}

// WithHTTPClient overrides the HTTP client used for upatch downloads.
func WithHTTPClient(client *http.Client) ShirudoOption {
	return func(s *ShirudoRuntime) {
		if client != nil {
			s.httpClient = client
		}
	}
}

// WithEventlogPath overrides the path to the Shirudo TPM eventlog file used to
// detect the NV writer key size (RSA-3072 vs RSA-2048 fallback).
func WithEventlogPath(path string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		s.eventlogPath = strings.TrimSpace(path)
	}
}

// WithHitsPath overrides the path to the local JSON/JSONL shield hit telemetry
// file. When unset, ShirudoRuntime checks <stateDir>/shield_hits.json and falls
// back to /run/shirudo/hits.json.
func WithHitsPath(path string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		s.hitsPath = strings.TrimSpace(path)
	}
}

func withFallbackHitsPath(path string) ShirudoOption {
	return func(s *ShirudoRuntime) {
		s.fallbackHitsPath = strings.TrimSpace(path)
	}
}

// ShirudoRuntime implements Runtime by shelling out to the shirudo-runtime CLI.
//
// Revert / unload convention: the operator builds a signed UNLOAD directive
// alongside each upatch artifact at <upatchDir>/<name>.unload.upatch. Treeward
// never holds the operator signing key; UnloadUpatch passes that directive path
// to `shirudo-runtime upatch unload <path>`.
//
// Ownership: Apply tracks upatches that appeared in a Treeward desired set in
// <stateDir>/owned.json (SHIRUDO_STATE_DIR, default /var/lib/treeward-agent)
// as a JSON object mapping upatch name -> payload sha256.
// Externally loaded upatches not present in owned.json are never unloaded.
type ShirudoRuntime struct {
	bin              string
	nodeID           string
	hostname         string
	upatchDir        string
	stateDir         string
	eventlogPath     string
	hitsPath         string
	fallbackHitsPath string
	rollout          string
	extraLabels      map[string]string
	connectorURL     string
	localToken       string
	localTokenFile   string
	tokenFn          func() (string, error)
	httpClient       *http.Client
	ownedLoaded      bool
	owned            map[string]string
	loggedExternal   map[string]bool
	hitsMu           sync.Mutex
	loggedHitsErr    map[string]string
}

func noRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func validateLabelKey(key string) error {
	if key == "" {
		return fmt.Errorf("empty label key")
	}
	if strings.Count(key, "/") > 1 {
		return fmt.Errorf("label key %q may contain at most one '/'", key)
	}
	name := key
	if slash := strings.IndexByte(key, '/'); slash >= 0 {
		prefix := key[:slash]
		name = key[slash+1:]
		if len(prefix) == 0 || len(prefix) > 253 || !labelPrefixRe.MatchString(prefix) {
			return fmt.Errorf("invalid label key prefix %q", prefix)
		}
		for _, seg := range strings.Split(prefix, ".") {
			if len(seg) > 63 {
				return fmt.Errorf("label key prefix segment %q exceeds 63 chars", seg)
			}
		}
	}
	if !labelNameRe.MatchString(name) {
		return fmt.Errorf("invalid label key name %q", name)
	}
	return nil
}

func validateLabelValue(val string) error {
	if val == "" {
		return fmt.Errorf("empty label value")
	}
	if !labelValueRe.MatchString(val) {
		return fmt.Errorf("invalid label value %q", val)
	}
	return nil
}

func isReservedExtraLabelKey(key string) bool {
	switch key {
	case types.LabelTPMNvWriter, "treeward.ai/runtime", "shirudo.io/status":
		return true
	}
	slash := strings.IndexByte(key, '/')
	if slash < 0 {
		return false
	}
	prefix := strings.ToLower(key[:slash])
	for _, domain := range []string{"kubernetes.io", "k8s.io"} {
		if prefix == domain || strings.HasSuffix(prefix, "."+domain) {
			return true
		}
	}
	return false
}

func validateExtraLabel(key, val string) error {
	if err := validateLabelKey(key); err != nil {
		return err
	}
	if isReservedExtraLabelKey(key) {
		return fmt.Errorf("reserved or runtime-authoritative label key %q", key)
	}
	if err := validateLabelValue(val); err != nil {
		return err
	}
	return nil
}

func parseExtraLabelsEnv(raw string) map[string]string {
	out := map[string]string{}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return out
	}
	if strings.HasPrefix(trimmed, "{") {
		var rawMap map[string]any
		if err := json.Unmarshal([]byte(trimmed), &rawMap); err != nil {
			log.Printf("shirudo: ignoring malformed TREEWARD_LABELS JSON: %v", err)
			return out
		}
		keys := make([]string, 0, len(rawMap))
		for k := range rawMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			rawVal := rawMap[k]
			val, ok := rawVal.(string)
			if !ok {
				log.Printf("shirudo: skipping label %q in TREEWARD_LABELS: value must be a string", k)
				continue
			}
			if err := validateExtraLabel(k, val); err != nil {
				log.Printf("shirudo: skipping label %q=%q in TREEWARD_LABELS: %v", k, val, err)
				continue
			}
			out[k] = val
		}
		return out
	}

	for _, part := range strings.Split(trimmed, ",") {
		entry := strings.TrimSpace(part)
		if entry == "" {
			log.Printf("shirudo: skipping empty label entry in TREEWARD_LABELS")
			continue
		}
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			log.Printf("shirudo: skipping malformed label entry %q in TREEWARD_LABELS: expected key=value", entry)
			continue
		}
		k := strings.TrimSpace(entry[:eq])
		v := strings.TrimSpace(entry[eq+1:])
		if err := validateExtraLabel(k, v); err != nil {
			log.Printf("shirudo: skipping label %q=%q in TREEWARD_LABELS: %v", k, v, err)
			continue
		}
		out[k] = v
	}
	return out
}

// NewShirudo constructs a ShirudoRuntime configured from environment variables
// (SHIRUDO_RUNTIME_BIN, NODE_NAME/HOSTNAME, SHIRUDO_UPATCH_DIR, SHIRUDO_STATE_DIR,
// SHIRUDO_EVENTLOG_PATH, TREEWARD_ROLLOUT, TREEWARD_LABELS, TREEWARD_RECIPE,
// TREEWARD_CONNECTOR_URL, TREEWARD_LOCAL_TOKEN) and optional overrides.
func NewShirudo(opts ...ShirudoOption) *ShirudoRuntime {
	host, _ := os.Hostname()
	hostname := env("NODE_NAME", env("HOSTNAME", host))
	if hostname == "" {
		hostname = "shirudo-node"
	}

	extraLabels := parseExtraLabelsEnv(os.Getenv("TREEWARD_LABELS"))
	if recipe := strings.TrimSpace(os.Getenv("TREEWARD_RECIPE")); recipe != "" {
		if err := validateLabelValue(recipe); err != nil {
			log.Printf("shirudo: ignoring invalid TREEWARD_RECIPE %q: %v", recipe, err)
		} else {
			extraLabels[types.LabelRecipe] = recipe
		}
	}

	s := &ShirudoRuntime{
		bin:              env("SHIRUDO_RUNTIME_BIN", DefaultShirudoBin),
		nodeID:           hostname,
		hostname:         hostname,
		upatchDir:        env("SHIRUDO_UPATCH_DIR", ""),
		stateDir:         env("SHIRUDO_STATE_DIR", DefaultShirudoStateDir),
		eventlogPath:     strings.TrimSpace(os.Getenv("SHIRUDO_EVENTLOG_PATH")),
		hitsPath:         strings.TrimSpace(os.Getenv("SHIRUDO_HITS_PATH")),
		fallbackHitsPath: DefaultShirudoFallbackHitsPath,
		rollout:          strings.TrimSpace(os.Getenv("TREEWARD_ROLLOUT")),
		extraLabels:      extraLabels,
		connectorURL:     strings.TrimRight(strings.TrimSpace(os.Getenv("TREEWARD_CONNECTOR_URL")), "/"),
		localToken:       os.Getenv("TREEWARD_LOCAL_TOKEN"),
		localTokenFile:   strings.TrimSpace(os.Getenv("TREEWARD_AGENT_TOKEN_FILE")),
		httpClient:       &http.Client{Timeout: defaultDownloadTimeout, CheckRedirect: noRedirect},
		owned:            map[string]string{},
		loggedExternal:   map[string]bool{},
		loggedHitsErr:    map[string]string{},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// Status invokes `shirudo-runtime status --json` and parses the response.
func (s *ShirudoRuntime) Status() (ShirudoStatus, error) {
	out, err := s.run("status", "--json")
	if err != nil {
		return ShirudoStatus{}, fmt.Errorf("shirudo status: %w", err)
	}
	var st ShirudoStatus
	if err := json.Unmarshal(out, &st); err != nil {
		return ShirudoStatus{}, fmt.Errorf("shirudo status: decode json: %w", err)
	}
	return st, nil
}

func validateUpatchName(name string) error {
	if name == "" {
		return fmt.Errorf("invalid upatch name: empty")
	}
	if strings.HasPrefix(name, "-") || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) || !upatchNameRe.MatchString(name) {
		return fmt.Errorf("invalid upatch name %q", name)
	}
	return nil
}

func validateUpatchPath(path string) error {
	if path == "" {
		return fmt.Errorf("invalid upatch path: empty")
	}
	if strings.HasPrefix(path, "-") {
		return fmt.Errorf("invalid upatch path %q: leading dash not allowed", path)
	}
	if strings.ContainsRune(path, 0) {
		return fmt.Errorf("invalid upatch path %q: null byte not allowed", path)
	}
	for _, seg := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return fmt.Errorf("invalid upatch path %q: parent traversal not allowed", path)
		}
	}
	return nil
}

func resolvePathWithinBase(baseDir, filename string) (string, error) {
	cleanBase := filepath.Clean(baseDir)
	joined := filepath.Join(cleanBase, filename)
	rel, err := filepath.Rel(cleanBase, joined)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("resolved path %q escapes upatch dir %q", joined, cleanBase)
	}
	return joined, nil
}

func (s *ShirudoRuntime) resolveUpatchPath(name string) (string, error) {
	if err := validateUpatchName(name); err != nil {
		return "", err
	}
	filename := name + upatchFileSuffix
	if s.upatchDir == "" {
		return filename, nil
	}
	return resolvePathWithinBase(s.upatchDir, filename)
}

func (s *ShirudoRuntime) resolveUnloadDirectivePath(name string) (string, error) {
	if err := validateUpatchName(name); err != nil {
		return "", err
	}
	filename := name + unloadDirectiveSuffix
	if s.upatchDir == "" {
		return filename, nil
	}
	return resolvePathWithinBase(s.upatchDir, filename)
}

// LoadUpatch invokes `shirudo-runtime upatch load <path>`.
func (s *ShirudoRuntime) LoadUpatch(path string) error {
	if err := validateUpatchPath(path); err != nil {
		return fmt.Errorf("shirudo upatch load %q: %w", path, err)
	}
	if _, err := s.run("upatch", "load", path); err != nil {
		return fmt.Errorf("shirudo upatch load %q: %w", path, err)
	}
	return nil
}

// UnloadDirectivePath returns the convention path for a signed UNLOAD directive:
// <upatchDir>/<name>.unload.upatch.
func (s *ShirudoRuntime) UnloadDirectivePath(name string) string {
	return filepath.Join(s.upatchDir, name+unloadDirectiveSuffix)
}

// UnloadUpatch invokes `shirudo-runtime upatch unload <path>` using the signed
// unload directive at <upatchDir>/<name>.unload.upatch. If the directive file
// is absent, it logs a clear error and does not invoke shirudo-runtime.
func (s *ShirudoRuntime) UnloadUpatch(name string) error {
	directivePath, err := s.resolveUnloadDirectivePath(name)
	if err != nil {
		return fmt.Errorf("shirudo upatch unload %q: %w", name, err)
	}
	if _, err := os.Stat(directivePath); err != nil {
		log.Printf("shirudo: cannot unload %q: unload directive %q unavailable: %v", name, directivePath, err)
		return fmt.Errorf("shirudo upatch unload %q: missing unload directive %q: %w", name, directivePath, err)
	}
	if _, err := s.run("upatch", "unload", directivePath); err != nil {
		return fmt.Errorf("shirudo upatch unload %q (%q): %w", name, directivePath, err)
	}
	return nil
}

// AttestRaw invokes `shirudo-runtime attest --nonce <hex>` and returns the raw JSON document.
func (s *ShirudoRuntime) AttestRaw(nonce string) (string, error) {
	if !hexNonceRe.MatchString(nonce) {
		return "", fmt.Errorf("shirudo attest: invalid hex nonce %q", nonce)
	}
	out, err := s.run("attest", "--nonce", nonce)
	if err != nil {
		return "", fmt.Errorf("shirudo attest: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func (s *ShirudoRuntime) Inventory() ([]types.Node, error) {
	st, err := s.Status()
	if err != nil {
		return nil, err
	}

	hostname := s.hostname
	if st.Hostname != "" {
		hostname = st.Hostname
	}
	nodeID := s.nodeID
	if nodeID == "" {
		nodeID = hostname
	}
	arch := st.Arch
	if arch == "" {
		arch = goruntime.GOARCH
	}
	kernel := st.Kernel
	if kernel == "" {
		kernel = readKernelRelease()
	}

	labels := make(map[string]string, len(s.extraLabels)+6)
	for k, v := range s.extraLabels {
		if isReservedExtraLabelKey(k) {
			continue
		}
		labels[k] = v
	}
	labels["kubernetes.io/hostname"] = hostname
	if arch != "" {
		labels["kubernetes.io/arch"] = arch
	}
	labels["treeward.ai/runtime"] = "shirudo"
	if st.Status != "" {
		labels["shirudo.io/status"] = st.Status
	} else {
		delete(labels, "shirudo.io/status")
	}
	if s.rollout != "" {
		labels[types.LabelRollout] = s.rollout
	}
	if nvWriter := s.detectTPMNvWriter(st); nvWriter != "" {
		labels[types.LabelTPMNvWriter] = nvWriter
	} else {
		delete(labels, types.LabelTPMNvWriter)
	}

	loaded := make([]string, len(st.UpatchesLoaded))
	copy(loaded, st.UpatchesLoaded)
	shieldHits := s.collectShieldHits(st)

	return []types.Node{
		{
			ID:         nodeID,
			Hostname:   hostname,
			Arch:       arch,
			Kernel:     kernel,
			Labels:     labels,
			Loaded:     loaded,
			ShieldHits: shieldHits,
		},
	}, nil
}

func (s *ShirudoRuntime) Apply(desired types.DesiredState) (map[string][]string, map[string][]string, error) {
	st, err := s.Status()
	if err != nil {
		return nil, nil, err
	}

	s.loadOwned()
	ownedDirty := false

	currentSet := make(map[string]struct{}, len(st.UpatchesLoaded))
	for _, name := range st.UpatchesLoaded {
		currentSet[name] = struct{}{}
	}

	want := desired.Nodes[s.nodeID]
	wantSet := make(map[string]struct{}, len(want))
	specs := make([]UpatchSpec, 0, len(want))
	var nodeErrs []string

	for _, d := range want {
		spec, err := ParseDesiredUpatch(d)
		if err != nil {
			nodeErrs = append(nodeErrs, fmt.Sprintf("shirudo upatch load %q: %v", d, err))
			continue
		}
		wantSet[spec.Name] = struct{}{}
		specs = append(specs, spec)
		if prevSHA, ok := s.owned[spec.Name]; !ok || prevSHA != spec.SHA256 {
			s.owned[spec.Name] = spec.SHA256
			ownedDirty = true
		}
	}

	// Load desired upatches that are not yet loaded.
	for _, spec := range specs {
		if _, ok := currentSet[spec.Name]; ok {
			continue
		}
		path, err := s.resolveUpatchPath(spec.Name)
		if err != nil {
			nodeErrs = append(nodeErrs, fmt.Sprintf("shirudo upatch load %q: %v", spec.Name, err))
			continue
		}
		if err := s.ensureUpatchFile(path, spec.SHA256); err != nil {
			nodeErrs = append(nodeErrs, fmt.Sprintf("shirudo upatch load %q: %v", spec.Name, err))
			continue
		}
		if err := s.LoadUpatch(path); err != nil {
			nodeErrs = append(nodeErrs, err.Error())
			continue
		}
		currentSet[spec.Name] = struct{}{}
	}

	// Unload currently loaded upatches that are owned by Treeward and no longer desired.
	for _, cur := range st.UpatchesLoaded {
		if _, ok := wantSet[cur]; ok {
			continue
		}
		recordedSHA, isOwned := s.owned[cur]
		if !isOwned {
			if !s.loggedExternal[cur] {
				log.Printf("shirudo: skipping externally loaded upatch %q (not managed by treeward)", cur)
				s.loggedExternal[cur] = true
			}
			continue
		}
		directivePath, err := s.resolveUnloadDirectivePath(cur)
		if err != nil {
			nodeErrs = append(nodeErrs, fmt.Sprintf("shirudo upatch unload %q: %v", cur, err))
			continue
		}
		if err := s.ensureUnloadDirectiveFile(directivePath, cur, recordedSHA); err != nil {
			nodeErrs = append(nodeErrs, err.Error())
			continue
		}
		if err := s.UnloadUpatch(cur); err != nil {
			nodeErrs = append(nodeErrs, err.Error())
			continue
		}
		delete(currentSet, cur)
		delete(s.owned, cur)
		ownedDirty = true
	}

	if ownedDirty {
		s.saveOwned()
	}

	loadedSlice := make([]string, 0, len(currentSet))
	for d := range currentSet {
		loadedSlice = append(loadedSlice, d)
	}
	sort.Strings(loadedSlice)

	loaded := map[string][]string{
		s.nodeID: loadedSlice,
	}
	errs := map[string][]string{}
	if len(nodeErrs) > 0 {
		errs[s.nodeID] = nodeErrs
	}
	return loaded, errs, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *ShirudoRuntime) ensureUpatchFile(destPath, expectedSHA string) error {
	if got, err := fileSHA256(destPath); err == nil && got == expectedSHA {
		return nil
	}
	if s.connectorURL == "" {
		return fmt.Errorf("upatch file %q missing or sha256 mismatch and connector URL is not configured", destPath)
	}
	url := fmt.Sprintf("%s/v1/upatches/%s", s.connectorURL, expectedSHA)
	return s.downloadAndVerify(url, destPath, expectedSHA, false)
}

func (s *ShirudoRuntime) ensureUnloadDirectiveFile(directivePath, name, recordedSHA string) error {
	if _, err := os.Stat(directivePath); err == nil {
		return nil
	}
	if recordedSHA == "" {
		return fmt.Errorf("shirudo upatch unload %q: missing unload directive %q and no recorded sha256 in owned state", name, directivePath)
	}
	if s.connectorURL == "" {
		return fmt.Errorf("shirudo upatch unload %q: missing unload directive %q and connector URL is not configured", name, directivePath)
	}
	url := fmt.Sprintf("%s/v1/upatches/%s/unload", s.connectorURL, recordedSHA)
	if err := s.downloadAndVerify(url, directivePath, recordedSHA, true); err != nil {
		return fmt.Errorf("shirudo upatch unload %q: %w", name, err)
	}
	return nil
}

// downloadAndVerify fetches url with bearer auth, enforces maxUpatchDownloadBytes,
// writes to a temp file in filepath.Dir(destPath), verifies sha256, chmods 0644,
// and renames into destPath. If preferHeaderSHA is true and the server returns a
// non-empty x-upatch-sha256 header, the response is verified against that header;
// otherwise it is verified against fallbackSHA.
func (s *ShirudoRuntime) downloadAndVerify(url, destPath, fallbackSHA string, preferHeaderSHA bool) error {
	client := s.httpClient
	if client == nil {
		client = &http.Client{Timeout: defaultDownloadTimeout, CheckRedirect: noRedirect}
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("download %s: %w", url, err)
	}
	if s.tokenFn != nil {
		tok, err := s.tokenFn()
		if err != nil {
			return fmt.Errorf("download %s: resolve auth token: %w", url, err)
		}
		if tok = strings.TrimSpace(tok); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	} else if s.localTokenFile != "" {
		tokBytes, err := os.ReadFile(s.localTokenFile)
		if err != nil {
			return fmt.Errorf("download %s: read agent token file %q: %w", url, s.localTokenFile, err)
		}
		tok := strings.TrimSpace(string(tokBytes))
		if tok == "" {
			return fmt.Errorf("download %s: agent token file %q is empty", url, s.localTokenFile)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	} else if s.localToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.localToken)
	}
	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", url, err)
	}
	defer res.Body.Close()

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 1024))
		return fmt.Errorf("download %s: HTTP %d: %s", url, res.StatusCode, strings.TrimSpace(string(body)))
	}

	expectedSHA := strings.ToLower(strings.TrimSpace(fallbackSHA))
	if preferHeaderSHA {
		if hdr := strings.TrimSpace(res.Header.Get("x-upatch-sha256")); hdr != "" {
			if !sha256HexRe.MatchString(hdr) {
				return fmt.Errorf("download %s: invalid x-upatch-sha256 header %q", url, hdr)
			}
			expectedSHA = strings.ToLower(hdr)
		}
	}

	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create upatch dir %q: %w", dir, err)
	}
	tmpFile, err := os.CreateTemp(dir, ".upatch-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmpFile, h), io.LimitReader(res.Body, maxUpatchDownloadBytes+1))
	if err != nil {
		cleanup()
		return fmt.Errorf("download %s: read body: %w", url, err)
	}
	if n > maxUpatchDownloadBytes {
		cleanup()
		return fmt.Errorf("download %s: response exceeds maximum size of %d bytes", url, maxUpatchDownloadBytes)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp file %q: %w", tmpPath, err)
	}

	actualSHA := hex.EncodeToString(h.Sum(nil))
	if expectedSHA != "" && actualSHA != expectedSHA {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("download %s: sha256 mismatch: got %s, want %s", url, actualSHA, expectedSHA)
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod temp file %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename %q -> %q: %w", tmpPath, destPath, err)
	}
	return nil
}

func (s *ShirudoRuntime) ownedStatePath() string {
	return filepath.Join(s.stateDir, ownedStateFilename)
}

func (s *ShirudoRuntime) loadOwned() {
	if s.ownedLoaded {
		return
	}
	s.ownedLoaded = true
	if s.owned == nil {
		s.owned = map[string]string{}
	}
	if s.loggedExternal == nil {
		s.loggedExternal = map[string]bool{}
	}
	if s.stateDir == "" {
		return
	}
	data, err := os.ReadFile(s.ownedStatePath())
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("shirudo: read owned state %q: %v", s.ownedStatePath(), err)
		}
		return
	}
	var obj map[string]string
	if err := json.Unmarshal(data, &obj); err == nil && obj != nil {
		for name, sha := range obj {
			if name != "" {
				s.owned[name] = sha
			}
		}
		return
	}
	// Transparent migration from legacy JSON string-list format.
	var names []string
	if err := json.Unmarshal(data, &names); err != nil {
		log.Printf("shirudo: decode owned state %q: %v", s.ownedStatePath(), err)
		return
	}
	for _, name := range names {
		if name != "" {
			s.owned[name] = ""
		}
	}
}

func (s *ShirudoRuntime) saveOwned() {
	if s.stateDir == "" {
		return
	}
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		log.Printf("shirudo: create state dir %q: %v", s.stateDir, err)
		return
	}
	out := make(map[string]string, len(s.owned))
	for name, sha := range s.owned {
		if name != "" {
			out[name] = sha
		}
	}
	data, err := json.Marshal(out)
	if err != nil {
		log.Printf("shirudo: encode owned state: %v", err)
		return
	}
	path := s.ownedStatePath()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		log.Printf("shirudo: write owned state %q: %v", tmp, err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		log.Printf("shirudo: rename owned state %q -> %q: %v", tmp, path, err)
	}
}

func (s *ShirudoRuntime) Attest(nonce string, nodes []types.Node, loaded map[string][]string) ([]types.AttestResult, error) {
	_ = loaded
	raw, err := s.AttestRaw(nonce)
	if err != nil {
		return nil, err
	}

	targets := nodes
	if len(targets) == 0 {
		targets = []types.Node{{ID: s.nodeID}}
	}

	results := make([]types.AttestResult, 0, len(targets))
	for _, n := range targets {
		results = append(results, types.AttestResult{
			NodeID: n.ID,
			Nonce:  nonce,
			Quote:  raw,
		})
	}
	return results, nil
}

func (s *ShirudoRuntime) run(args ...string) ([]byte, error) {
	cmd := exec.Command(s.bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}

func readKernelRelease() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	if s := strings.TrimSpace(string(b)); s != "" {
		return s
	}
	return "unknown"
}

func readBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// classifyNVWriterPublicHex classifies a hex-encoded RSA NV writer public modulus.
// 256 bytes (512 hex chars) -> rsa2048-fallback; 384 bytes (768 hex chars) -> rsa3072.
func classifyNVWriterPublicHex(hexStr string) string {
	s := strings.TrimSpace(hexStr)
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")
	if s == "" {
		return ""
	}
	raw, err := hex.DecodeString(s)
	if err != nil {
		return ""
	}
	return classifyNVWriterKeyLen(len(raw))
}

func classifyNVWriterKeyLen(n int) string {
	switch n {
	case 256:
		return types.TPMNvWriterRSA2048Fallback
	case 384:
		return types.TPMNvWriterRSA3072
	default:
		return ""
	}
}

func detectTPMNvWriterFromStatus(st ShirudoStatus) string {
	tpmMap, ok := st.TPM.(map[string]any)
	if !ok || tpmMap == nil {
		return ""
	}
	if pub, ok := tpmMap["nv_writer_public"].(string); ok && pub != "" {
		if v := classifyNVWriterPublicHex(pub); v != "" {
			return v
		}
	}
	if l, ok := tpmMap["nv_writer_public_len"].(float64); ok {
		if v := classifyNVWriterKeyLen(int(l)); v != "" {
			return v
		}
	}
	if bits, ok := tpmMap["nv_writer_bits"].(float64); ok {
		switch int(bits) {
		case 2048:
			return types.TPMNvWriterRSA2048Fallback
		case 3072:
			return types.TPMNvWriterRSA3072
		}
	}
	for _, key := range []string{"nv_writer_alg", "nv_writer"} {
		if raw, ok := tpmMap[key].(string); ok {
			switch strings.ToLower(strings.TrimSpace(raw)) {
			case "rsa2048-fallback", "rsa2048", "rsa-2048":
				return types.TPMNvWriterRSA2048Fallback
			case "rsa3072", "rsa-3072":
				return types.TPMNvWriterRSA3072
			}
		}
	}
	return ""
}

type shirudoEventlogEntry struct {
	Type           string `json:"type"`
	BootID         string `json:"boot_id"`
	NVName         string `json:"nv_name"`
	NVWriterPublic string `json:"nv_writer_public"`
}

func detectTPMNvWriterFromEventlog(path, wantNVName, wantBootID string) string {
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var exactMatch string
	var lastInit string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry shirudoEventlogEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if entry.Type != "" && entry.Type != "init" {
			continue
		}
		if entry.NVWriterPublic == "" {
			continue
		}
		lastInit = entry.NVWriterPublic
		if (wantNVName != "" && entry.NVName == wantNVName) ||
			(wantBootID != "" && entry.BootID == wantBootID) {
			exactMatch = entry.NVWriterPublic
		}
	}
	if exactMatch != "" {
		return classifyNVWriterPublicHex(exactMatch)
	}
	if lastInit != "" {
		return classifyNVWriterPublicHex(lastInit)
	}
	return ""
}

func (s *ShirudoRuntime) detectTPMNvWriter(st ShirudoStatus) string {
	if v := detectTPMNvWriterFromStatus(st); v != "" {
		return v
	}
	eventlogPath := s.eventlogPath
	if eventlogPath == "" {
		if st.Assets != nil && st.Assets.Root != "" {
			eventlogPath = filepath.Join(st.Assets.Root, "eventlog")
		} else {
			eventlogPath = "/var/lib/shirudo/eventlog"
		}
	}
	var wantNVName string
	if tpmMap, ok := st.TPM.(map[string]any); ok && tpmMap != nil {
		if nvName, ok := tpmMap["nv_name"].(string); ok {
			wantNVName = strings.TrimSpace(nvName)
		}
	}
	return detectTPMNvWriterFromEventlog(eventlogPath, wantNVName, readBootID())
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func normalizeUpatchHitName(raw string) (string, bool) {
	name := strings.TrimSpace(raw)
	if idx := strings.Index(name, "@sha256:"); idx > 0 {
		name = name[:idx]
	}
	if err := validateUpatchName(name); err != nil {
		return "", false
	}
	return name, true
}

func clampHitCount(n int64) int64 {
	if n < 0 {
		return 0
	}
	if n > maxHitCounterValue {
		return maxHitCounterValue
	}
	return n
}

func sanitizeHitDetail(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	s := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(s) <= maxHitDetailRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxHitDetailRunes])
}

func sanitizeHitTimestamp(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 64 {
		return ""
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	return ""
}

func newerTimestamp(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	ta, errA := time.Parse(time.RFC3339Nano, a)
	tb, errB := time.Parse(time.RFC3339Nano, b)
	if errA == nil && errB == nil {
		if tb.After(ta) || tb.Equal(ta) {
			return b
		}
		return a
	}
	return b
}

func mergeShieldHitStat(prev, next types.ShieldHitStat) types.ShieldHitStat {
	out := prev
	if next.Blocked > out.Blocked {
		out.Blocked = next.Blocked
	}
	if next.LastBlockedAt != "" {
		if out.LastBlockedAt == "" {
			out.LastBlockedAt = next.LastBlockedAt
		} else {
			prevAt := out.LastBlockedAt
			out.LastBlockedAt = newerTimestamp(out.LastBlockedAt, next.LastBlockedAt)
			if out.LastBlockedAt == next.LastBlockedAt && next.LastDetail != "" {
				out.LastDetail = next.LastDetail
			} else if out.LastBlockedAt != prevAt && next.LastDetail != "" {
				out.LastDetail = next.LastDetail
			}
		}
	}
	if next.LastDetail != "" && (out.LastDetail == "" || next.Blocked >= prev.Blocked) {
		out.LastDetail = next.LastDetail
	}
	return out
}

func pickStatusHitCount(blocked, denied, hits *int64, eventsRaw json.RawMessage) (int64, bool) {
	for _, ptr := range []*int64{blocked, denied, hits} {
		if ptr != nil && *ptr >= 0 {
			return *ptr, true
		}
	}
	if len(eventsRaw) > 0 && string(eventsRaw) != "null" {
		var evCount int64
		if err := json.Unmarshal(eventsRaw, &evCount); err == nil && evCount >= 0 {
			return evCount, true
		}
		var evSlice []json.RawMessage
		if err := json.Unmarshal(eventsRaw, &evSlice); err == nil {
			return int64(len(evSlice)), true
		}
	}
	return 0, false
}

type rawHitStatObject struct {
	Blocked            *int64 `json:"blocked,omitempty"`
	Denied             *int64 `json:"denied,omitempty"`
	Hits               *int64 `json:"hits,omitempty"`
	Count              *int64 `json:"count,omitempty"`
	LastBlockedAt      string `json:"lastBlockedAt,omitempty"`
	LastBlockedAtSnake string `json:"last_blocked_at,omitempty"`
	At                 string `json:"at,omitempty"`
	LastDetail         string `json:"lastDetail,omitempty"`
	LastDetailSnake    string `json:"last_detail,omitempty"`
	Detail             string `json:"detail,omitempty"`
}

type rawHitEventLine struct {
	Upatch             string `json:"upatch,omitempty"`
	Name               string `json:"name,omitempty"`
	Shield             string `json:"shield,omitempty"`
	Blocked            *int64 `json:"blocked,omitempty"`
	Denied             *int64 `json:"denied,omitempty"`
	Hits               *int64 `json:"hits,omitempty"`
	Count              *int64 `json:"count,omitempty"`
	Delta              *int64 `json:"delta,omitempty"`
	At                 string `json:"at,omitempty"`
	TS                 string `json:"ts,omitempty"`
	Timestamp          string `json:"timestamp,omitempty"`
	LastBlockedAt      string `json:"lastBlockedAt,omitempty"`
	LastBlockedAtSnake string `json:"last_blocked_at,omitempty"`
	Detail             string `json:"detail,omitempty"`
	LastDetail         string `json:"lastDetail,omitempty"`
	LastDetailSnake    string `json:"last_detail,omitempty"`
	Message            string `json:"message,omitempty"`
}

func parseShieldHitMap(entries map[string]json.RawMessage) (map[string]types.ShieldHitStat, error) {
	out := make(map[string]types.ShieldHitStat)
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, rawKey := range keys {
		cleanName, ok := normalizeUpatchHitName(rawKey)
		if !ok {
			continue
		}
		if len(out) >= maxTrackedHitUpatches {
			if _, exists := out[cleanName]; !exists {
				continue
			}
		}
		rawVal := bytes.TrimSpace(entries[rawKey])
		if len(rawVal) == 0 || string(rawVal) == "null" {
			continue
		}
		var n int64
		if err := json.Unmarshal(rawVal, &n); err == nil {
			if n < 0 {
				return nil, fmt.Errorf("negative hit counter for %q", rawKey)
			}
			out[cleanName] = mergeShieldHitStat(out[cleanName], types.ShieldHitStat{
				Blocked: clampHitCount(n),
			})
			continue
		}
		var obj rawHitStatObject
		if err := json.Unmarshal(rawVal, &obj); err != nil {
			return nil, fmt.Errorf("decode hit stat for %q: %w", rawKey, err)
		}
		var count int64
		for _, ptr := range []*int64{obj.Blocked, obj.Denied, obj.Hits, obj.Count} {
			if ptr != nil {
				if *ptr < 0 {
					return nil, fmt.Errorf("negative hit counter for %q", rawKey)
				}
				count = *ptr
				break
			}
		}
		lastAt := sanitizeHitTimestamp(firstNonEmpty(obj.LastBlockedAt, obj.LastBlockedAtSnake, obj.At))
		lastDetail := sanitizeHitDetail(firstNonEmpty(obj.LastDetail, obj.LastDetailSnake, obj.Detail))
		out[cleanName] = mergeShieldHitStat(out[cleanName], types.ShieldHitStat{
			Blocked:       clampHitCount(count),
			LastBlockedAt: lastAt,
			LastDetail:    lastDetail,
		})
	}
	return out, nil
}

func parseSingleHitEvent(data []byte) (string, types.ShieldHitStat, bool, error) {
	var ev rawHitEventLine
	if err := json.Unmarshal(data, &ev); err != nil {
		return "", types.ShieldHitStat{}, false, err
	}
	rawName := firstNonEmpty(ev.Upatch, ev.Name, ev.Shield)
	if rawName == "" {
		return "", types.ShieldHitStat{}, false, nil
	}
	cleanName, ok := normalizeUpatchHitName(rawName)
	if !ok {
		return "", types.ShieldHitStat{}, false, fmt.Errorf("invalid upatch name %q in hit event", rawName)
	}
	count := int64(1)
	for _, ptr := range []*int64{ev.Blocked, ev.Denied, ev.Hits, ev.Count, ev.Delta} {
		if ptr != nil {
			if *ptr < 0 {
				return "", types.ShieldHitStat{}, false, fmt.Errorf("negative hit count in event for %q", cleanName)
			}
			count = *ptr
			break
		}
	}
	at := sanitizeHitTimestamp(firstNonEmpty(ev.At, ev.LastBlockedAt, ev.LastBlockedAtSnake, ev.TS, ev.Timestamp))
	detail := sanitizeHitDetail(firstNonEmpty(ev.Detail, ev.LastDetail, ev.LastDetailSnake, ev.Message))
	return cleanName, types.ShieldHitStat{
		Blocked:       clampHitCount(count),
		LastBlockedAt: at,
		LastDetail:    detail,
	}, true, nil
}

func parseShieldHitsJSONL(data []byte) (map[string]types.ShieldHitStat, error) {
	out := make(map[string]types.ShieldHitStat)
	var firstErr error
	parsedLines := 0
	for _, rawLine := range bytes.Split(data, []byte("\n")) {
		line := bytes.TrimSpace(rawLine)
		if len(line) == 0 {
			continue
		}
		name, stat, isEvent, err := parseSingleHitEvent(line)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !isEvent {
			if firstErr == nil {
				firstErr = fmt.Errorf("jsonl line missing upatch name")
			}
			continue
		}
		parsedLines++
		if len(out) >= maxTrackedHitUpatches {
			if _, exists := out[name]; !exists {
				continue
			}
		}
		cur := out[name]
		cur.Blocked = clampHitCount(cur.Blocked + stat.Blocked)
		if stat.LastBlockedAt != "" {
			cur.LastBlockedAt = newerTimestamp(cur.LastBlockedAt, stat.LastBlockedAt)
		}
		if stat.LastDetail != "" {
			cur.LastDetail = stat.LastDetail
		}
		out[name] = cur
	}
	if parsedLines == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, firstErr
}

func parseShieldHitsBytes(data []byte) (map[string]types.ShieldHitStat, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}

	// Single JSON object: wrapper {"upatches": ...}, single event {"upatch": ...}, or direct map.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err == nil && top != nil {
		for _, wrapKey := range []string{"upatches", "shieldHits", "shield_hits"} {
			if rawWrap, ok := top[wrapKey]; ok {
				var inner map[string]json.RawMessage
				if err := json.Unmarshal(rawWrap, &inner); err != nil {
					return nil, fmt.Errorf("decode %q wrapper: %w", wrapKey, err)
				}
				return parseShieldHitMap(inner)
			}
		}
		if name, stat, isEvent, evErr := parseSingleHitEvent(trimmed); evErr == nil && isEvent {
			// Distinguish an event line ({"upatch":"foo","blocked":1}) from a map keyed by "upatch"
			// where the value would be a number/stat object rather than a string upatch identifier.
			return map[string]types.ShieldHitStat{name: stat}, nil
		} else if evErr != nil {
			var probe struct {
				Upatch json.RawMessage `json:"upatch"`
				Name   json.RawMessage `json:"name"`
				Shield json.RawMessage `json:"shield"`
			}
			if json.Unmarshal(trimmed, &probe) == nil {
				for _, f := range []json.RawMessage{probe.Upatch, probe.Name, probe.Shield} {
					var str string
					if len(f) > 0 && json.Unmarshal(f, &str) == nil && str != "" {
						return nil, evErr
					}
				}
			}
		}
		return parseShieldHitMap(top)
	}

	// Multi-line JSONL event stream.
	return parseShieldHitsJSONL(trimmed)
}

func (s *ShirudoRuntime) logHitsErrorOnce(path string, err error) {
	if err == nil {
		return
	}
	msg := err.Error()
	s.hitsMu.Lock()
	defer s.hitsMu.Unlock()
	if s.loggedHitsErr == nil {
		s.loggedHitsErr = map[string]string{}
	}
	if s.loggedHitsErr[path] == msg {
		return
	}
	s.loggedHitsErr[path] = msg
	log.Printf("shirudo: ignoring malformed shield hits file %q: %v", path, err)
}

func (s *ShirudoRuntime) clearHitsError(path string) {
	s.hitsMu.Lock()
	defer s.hitsMu.Unlock()
	delete(s.loggedHitsErr, path)
}

func (s *ShirudoRuntime) shieldHitsCandidatePaths() []string {
	if s.hitsPath != "" {
		return []string{s.hitsPath}
	}
	candidates := make([]string, 0, 2)
	if s.stateDir != "" {
		candidates = append(candidates, filepath.Join(s.stateDir, defaultShieldHitsFilename))
	}
	if s.fallbackHitsPath != "" {
		candidates = append(candidates, s.fallbackHitsPath)
	}
	return candidates
}

func (s *ShirudoRuntime) readShieldHitsFile() map[string]types.ShieldHitStat {
	for _, path := range s.shieldHitsCandidatePaths() {
		f, err := os.Open(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			s.logHitsErrorOnce(path, err)
			return nil
		}
		data, readErr := io.ReadAll(io.LimitReader(f, maxHitsFileBytes+1))
		_ = f.Close()
		if readErr != nil {
			s.logHitsErrorOnce(path, readErr)
			return nil
		}
		if len(data) > maxHitsFileBytes {
			s.logHitsErrorOnce(path, fmt.Errorf("exceeds %d byte limit", maxHitsFileBytes))
			return nil
		}
		hits, parseErr := parseShieldHitsBytes(data)
		if parseErr != nil {
			s.logHitsErrorOnce(path, parseErr)
			if len(hits) == 0 {
				return nil
			}
			return hits
		}
		s.clearHitsError(path)
		return hits
	}
	return nil
}

func (s *ShirudoRuntime) collectShieldHits(st ShirudoStatus) map[string]types.ShieldHitStat {
	merged := types.CloneShieldHits(st.UpatchHits)
	fileHits := s.readShieldHitsFile()
	if len(fileHits) == 0 {
		return merged
	}
	if merged == nil {
		merged = make(map[string]types.ShieldHitStat, len(fileHits))
	}
	for name, stat := range fileHits {
		if len(merged) >= maxTrackedHitUpatches {
			if _, exists := merged[name]; !exists {
				continue
			}
		}
		merged[name] = mergeShieldHitStat(merged[name], stat)
	}
	return types.CloneShieldHits(merged)
}
