package runtime

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/treeward-ai/treeward/internal/types"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeFakeShirudo(t *testing.T, script string) (binPath, logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls.log")
	binPath = filepath.Join(dir, "shirudo-runtime")

	full := "#!/bin/sh\n" +
		"echo \"$@\" >> \"" + logPath + "\"\n" +
		script + "\n"

	if err := os.WriteFile(binPath, []byte(full), 0o755); err != nil {
		t.Fatalf("write fake shirudo-runtime: %v", err)
	}
	return binPath, logPath
}

func readCallLog(t *testing.T, logPath string) []string {
	t.Helper()
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read call log: %v", err)
	}
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func TestShirudoStatusAndInventory(t *testing.T) {
	bin, logPath := writeFakeShirudo(t, `
if [ "$1" = "status" ] && [ "$2" = "--json" ]; then
  cat <<'JSON'
{"status":"ok","upatches_loaded":["patch-a","patch-b"],"tpm":{"present":true,"pcr":10},"kernel":"6.8.0-shirudo","arch":"amd64","hostname":"lab-vm-1"}
JSON
  exit 0
fi
echo "unexpected args: $@" >&2
exit 1
`)

	rt := NewShirudo(WithShirudoBin(bin), WithNodeID("lab-vm-1"))

	st, err := rt.Status()
	if err != nil {
		t.Fatalf("Status() error: %v", err)
	}
	if st.Status != "ok" {
		t.Fatalf("Status.Status = %q, want %q", st.Status, "ok")
	}
	if !reflect.DeepEqual(st.UpatchesLoaded, []string{"patch-a", "patch-b"}) {
		t.Fatalf("Status.UpatchesLoaded = %v, want [patch-a patch-b]", st.UpatchesLoaded)
	}
	if st.TPM == nil {
		t.Fatalf("Status.TPM = nil, want non-nil")
	}

	nodes, err := rt.Inventory()
	if err != nil {
		t.Fatalf("Inventory() error: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("len(nodes) = %d, want 1", len(nodes))
	}
	n := nodes[0]
	if n.ID != "lab-vm-1" || n.Hostname != "lab-vm-1" || n.Kernel != "6.8.0-shirudo" || n.Arch != "amd64" {
		t.Fatalf("unexpected node: %+v", n)
	}
	if !reflect.DeepEqual(n.Loaded, []string{"patch-a", "patch-b"}) {
		t.Fatalf("node.Loaded = %v, want [patch-a patch-b]", n.Loaded)
	}
	if n.Labels["treeward.ai/runtime"] != "shirudo" {
		t.Fatalf("missing runtime label: %+v", n.Labels)
	}

	calls := readCallLog(t, logPath)
	if len(calls) != 2 || calls[0] != "status --json" || calls[1] != "status --json" {
		t.Fatalf("unexpected calls: %v", calls)
	}
}

func TestShirudoApplyLoadAndUnload(t *testing.T) {
	bin, logPath := writeFakeShirudo(t, `
case "$1" in
  status)
    echo '{"status":"ok","upatches_loaded":["old-patch","keep-patch"]}'
    exit 0
    ;;
  upatch)
    if [ "$2" = "load" ] && [ -n "$3" ]; then
      exit 0
    fi
    if [ "$2" = "unload" ] && [ -n "$3" ]; then
      exit 0
    fi
    ;;
esac
echo "unexpected args: $@" >&2
exit 1
`)

	upatchDir := t.TempDir()
	stateDir := t.TempDir()

	// Seed owned state (legacy string list) and signed unload directive for old-patch.
	if err := os.WriteFile(filepath.Join(stateDir, "owned.json"), []byte(`["old-patch","keep-patch"]`), 0o644); err != nil {
		t.Fatalf("write owned.json: %v", err)
	}
	directivePath := filepath.Join(upatchDir, "old-patch.unload.upatch")
	if err := os.WriteFile(directivePath, []byte("signed-unload-directive"), 0o644); err != nil {
		t.Fatalf("write unload directive: %v", err)
	}
	newPayload := []byte("signed-new-patch-bytes")
	newSHA := sha256Hex(newPayload)
	newPath := filepath.Join(upatchDir, "new-patch.upatch")
	if err := os.WriteFile(newPath, newPayload, 0o644); err != nil {
		t.Fatalf("write new-patch.upatch: %v", err)
	}
	keepSHA := sha256Hex([]byte("keep-patch-bytes"))

	rt := NewShirudo(
		WithShirudoBin(bin),
		WithNodeID("node-1"),
		WithUpatchDir(upatchDir),
		WithStateDir(stateDir),
	)

	desired := types.DesiredState{
		Nodes: map[string][]string{
			"node-1": {
				"keep-patch@sha256:" + keepSHA,
				"new-patch@sha256:" + newSHA,
			},
		},
	}

	loaded, errs, err := rt.Apply(desired)
	if err != nil {
		t.Fatalf("Apply() error: %v", err)
	}
	if len(errs) != 0 {
		t.Fatalf("Apply() errs = %v, want empty", errs)
	}
	wantLoaded := []string{"keep-patch", "new-patch"}
	if !reflect.DeepEqual(loaded["node-1"], wantLoaded) {
		t.Fatalf("loaded[node-1] = %v, want %v", loaded["node-1"], wantLoaded)
	}

	calls := readCallLog(t, logPath)
	wantCalls := []string{
		"status --json",
		"upatch load " + newPath,
		"upatch unload " + directivePath,
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("calls = %v, want %v", calls, wantCalls)
	}
}

func TestShirudoApplyUnloadMissingDirective(t *testing.T) {
	bin, logPath := writeFakeShirudo(t, `
case "$1" in
  status)
    echo '{"status":"ok","upatches_loaded":["old-patch"]}'
    exit 0
    ;;
  upatch)
    echo "should not be called" >&2
    exit 1
    ;;
esac
exit 1
`)

	upatchDir := t.TempDir()
	stateDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stateDir, "owned.json"), []byte(`["old-patch"]`), 0o644); err != nil {
		t.Fatalf("write owned.json: %v", err)
	}

	rt := NewShirudo(
		WithShirudoBin(bin),
		WithNodeID("node-1"),
		WithUpatchDir(upatchDir),
		WithStateDir(stateDir),
	)

	loaded, errs, err := rt.Apply(types.DesiredState{
		Nodes: map[string][]string{"node-1": {}},
	})
	if err != nil {
		t.Fatalf("Apply() top-level error: %v", err)
	}
	if !reflect.DeepEqual(loaded["node-1"], []string{"old-patch"}) {
		t.Fatalf("loaded[node-1] = %v, want [old-patch]", loaded["node-1"])
	}
	if len(errs["node-1"]) != 1 || !strings.Contains(errs["node-1"][0], "missing unload directive") {
		t.Fatalf("errs[node-1] = %v, want missing unload directive error", errs["node-1"])
	}

	calls := readCallLog(t, logPath)
	wantCalls := []string{"status --json"}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("calls = %v, want %v (no unload call should be made)", calls, wantCalls)
	}
}

func TestShirudoApplySkipsExternalUpatch(t *testing.T) {
	bin, logPath := writeFakeShirudo(t, `
case "$1" in
  status)
    echo '{"status":"ok","upatches_loaded":["app-sandbox"]}'
    exit 0
    ;;
  upatch)
    echo "should not unload external upatch" >&2
    exit 1
    ;;
esac
exit 1
`)

	upatchDir := t.TempDir()
	stateDir := t.TempDir()
	// Even if a directive file happened to exist, an external upatch not in owned.json must never be unloaded.
	if err := os.WriteFile(filepath.Join(upatchDir, "app-sandbox.unload.upatch"), []byte("directive"), 0o644); err != nil {
		t.Fatalf("write directive: %v", err)
	}

	rt := NewShirudo(
		WithShirudoBin(bin),
		WithNodeID("node-1"),
		WithUpatchDir(upatchDir),
		WithStateDir(stateDir),
	)

	loaded, errs, err := rt.Apply(types.DesiredState{
		Nodes: map[string][]string{"node-1": {}},
	})
	if err != nil {
		t.Fatalf("Apply() error: %v", err)
	}
	if len(errs) != 0 {
		t.Fatalf("Apply() errs = %v, want empty", errs)
	}
	if !reflect.DeepEqual(loaded["node-1"], []string{"app-sandbox"}) {
		t.Fatalf("loaded[node-1] = %v, want [app-sandbox]", loaded["node-1"])
	}

	calls := readCallLog(t, logPath)
	if !reflect.DeepEqual(calls, []string{"status --json"}) {
		t.Fatalf("calls = %v, want [status --json]", calls)
	}
}

func TestShirudoApplyOwnedUpatchDroppedFromDesiredIsUnloaded(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "loaded.txt")
	bin, logPath := writeFakeShirudo(t, `
STATE_FILE="`+stateFile+`"
case "$1" in
  status)
    if [ -f "$STATE_FILE" ]; then
      echo '{"status":"ok","upatches_loaded":["app-sandbox","managed-patch"]}'
    else
      echo '{"status":"ok","upatches_loaded":["app-sandbox"]}'
    fi
    exit 0
    ;;
  upatch)
    if [ "$2" = "load" ] && [ -n "$3" ]; then
      touch "$STATE_FILE"
      exit 0
    fi
    if [ "$2" = "unload" ] && [ -n "$3" ]; then
      rm -f "$STATE_FILE"
      exit 0
    fi
    ;;
esac
echo "unexpected args: $@" >&2
exit 1
`)

	upatchDir := t.TempDir()
	stateDir := t.TempDir()
	managedPayload := []byte("signed-managed-patch")
	managedSHA := sha256Hex(managedPayload)
	managedPath := filepath.Join(upatchDir, "managed-patch.upatch")
	if err := os.WriteFile(managedPath, managedPayload, 0o644); err != nil {
		t.Fatalf("write managed-patch.upatch: %v", err)
	}
	directivePath := filepath.Join(upatchDir, "managed-patch.unload.upatch")
	if err := os.WriteFile(directivePath, []byte("signed-unload-directive"), 0o644); err != nil {
		t.Fatalf("write directive: %v", err)
	}

	// Cycle 1: managed-patch is desired -> loaded and recorded in owned.json.
	rt1 := NewShirudo(
		WithShirudoBin(bin),
		WithNodeID("node-1"),
		WithUpatchDir(upatchDir),
		WithStateDir(stateDir),
	)
	loaded, errs, err := rt1.Apply(types.DesiredState{
		Nodes: map[string][]string{"node-1": {"managed-patch@sha256:" + managedSHA}},
	})
	if err != nil {
		t.Fatalf("cycle 1 Apply() error: %v", err)
	}
	if len(errs) != 0 {
		t.Fatalf("cycle 1 errs = %v, want empty", errs)
	}
	if !reflect.DeepEqual(loaded["node-1"], []string{"app-sandbox", "managed-patch"}) {
		t.Fatalf("cycle 1 loaded = %v, want [app-sandbox managed-patch]", loaded["node-1"])
	}

	// Cycle 2 (fresh runtime instance reading persisted owned.json): managed-patch dropped from desired.
	rt2 := NewShirudo(
		WithShirudoBin(bin),
		WithNodeID("node-1"),
		WithUpatchDir(upatchDir),
		WithStateDir(stateDir),
	)
	loaded, errs, err = rt2.Apply(types.DesiredState{
		Nodes: map[string][]string{"node-1": {}},
	})
	if err != nil {
		t.Fatalf("cycle 2 Apply() error: %v", err)
	}
	if len(errs) != 0 {
		t.Fatalf("cycle 2 errs = %v, want empty", errs)
	}
	if !reflect.DeepEqual(loaded["node-1"], []string{"app-sandbox"}) {
		t.Fatalf("cycle 2 loaded = %v, want [app-sandbox]", loaded["node-1"])
	}

	calls := readCallLog(t, logPath)
	wantCalls := []string{
		"status --json",
		"upatch load " + managedPath,
		"status --json",
		"upatch unload " + directivePath,
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("calls = %v, want %v", calls, wantCalls)
	}
}

func TestShirudoApplyRecordsLoadError(t *testing.T) {
	bin, _ := writeFakeShirudo(t, `
case "$1" in
  status)
    echo '{"status":"ok","upatches_loaded":[]}'
    exit 0
    ;;
  upatch)
    if [ "$2" = "load" ]; then
      echo "signature verification failed" >&2
      exit 1
    fi
    ;;
esac
exit 1
`)

	upatchDir := t.TempDir()
	badPayload := []byte("bad-sig-payload")
	badSHA := sha256Hex(badPayload)
	if err := os.WriteFile(filepath.Join(upatchDir, "bad-patch.upatch"), badPayload, 0o644); err != nil {
		t.Fatalf("write bad-patch.upatch: %v", err)
	}

	rt := NewShirudo(WithShirudoBin(bin), WithNodeID("node-1"), WithUpatchDir(upatchDir), WithStateDir(t.TempDir()))
	loaded, errs, err := rt.Apply(types.DesiredState{
		Nodes: map[string][]string{"node-1": {"bad-patch@sha256:" + badSHA}},
	})
	if err != nil {
		t.Fatalf("Apply() returned top-level error: %v", err)
	}
	if len(loaded["node-1"]) != 0 {
		t.Fatalf("loaded[node-1] = %v, want empty", loaded["node-1"])
	}
	if len(errs["node-1"]) != 1 || !strings.Contains(errs["node-1"][0], "signature verification failed") {
		t.Fatalf("errs[node-1] = %v, want signature verification failed", errs["node-1"])
	}
}

func TestShirudoAttest(t *testing.T) {
	bin, logPath := writeFakeShirudo(t, `
if [ "$1" = "attest" ] && [ "$2" = "--nonce" ] && [ -n "$3" ]; then
  printf '{"nonce":"%s","tpm_quote":"deadbeef","pcrs":{"10":"abc"}}\n' "$3"
  exit 0
fi
echo "unexpected args: $@" >&2
exit 1
`)

	nonce := "a1b2c3d4e5f60718"
	rt := NewShirudo(WithShirudoBin(bin), WithNodeID("node-1"), WithStateDir(t.TempDir()))
	nodes := []types.Node{{ID: "node-1"}}
	results, err := rt.Attest(nonce, nodes, nil)
	if err != nil {
		t.Fatalf("Attest() error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("len(results) = %d, want 1", len(results))
	}
	if results[0].NodeID != "node-1" || results[0].Nonce != nonce {
		t.Fatalf("unexpected attest result metadata: %+v", results[0])
	}

	var doc map[string]any
	if err := json.Unmarshal([]byte(results[0].Quote), &doc); err != nil {
		t.Fatalf("Quote is not valid JSON: %v (%q)", err, results[0].Quote)
	}
	if doc["nonce"] != nonce {
		t.Fatalf("doc[nonce] = %v, want %s", doc["nonce"], nonce)
	}

	calls := readCallLog(t, logPath)
	if !reflect.DeepEqual(calls, []string{"attest --nonce " + nonce}) {
		t.Fatalf("calls = %v, want [attest --nonce %s]", calls, nonce)
	}
}

func TestShirudoRejectsPathTraversalAndFlagInjection(t *testing.T) {
	bin, logPath := writeFakeShirudo(t, `
case "$1" in
  status)
    echo '{"status":"ok","upatches_loaded":[]}'
    exit 0
    ;;
  upatch|attest)
    echo "should not be invoked with untrusted args: $@" >&2
    exit 1
    ;;
esac
exit 1
`)

	upatchDir := t.TempDir()
	stateDir := t.TempDir()
	rt := NewShirudo(
		WithShirudoBin(bin),
		WithNodeID("node-1"),
		WithUpatchDir(upatchDir),
		WithStateDir(stateDir),
	)

	badNames := []string{
		"../evil",
		"foo/../bar",
		"/etc/passwd",
		`..\evil`,
		"--help",
		"-v",
		"",
		"bad name",
	}

	// Apply must reject all bad upatch names without calling shirudo-runtime upatch load.
	loaded, errs, err := rt.Apply(types.DesiredState{
		Nodes: map[string][]string{"node-1": badNames},
	})
	if err != nil {
		t.Fatalf("Apply() top-level error: %v", err)
	}
	if len(loaded["node-1"]) != 0 {
		t.Fatalf("loaded[node-1] = %v, want empty", loaded["node-1"])
	}
	if len(errs["node-1"]) != len(badNames) {
		t.Fatalf("len(errs[node-1]) = %d, want %d (errs=%v)", len(errs["node-1"]), len(badNames), errs["node-1"])
	}

	// UnloadUpatch must reject all bad upatch names.
	for _, name := range badNames {
		if err := rt.UnloadUpatch(name); err == nil {
			t.Fatalf("UnloadUpatch(%q) expected error, got nil", name)
		}
	}

	// LoadUpatch must reject leading dashes and parent traversal segments.
	for _, p := range []string{"--help", "-x", "../evil.upatch", "/var/lib/../etc/passwd", ""} {
		if err := rt.LoadUpatch(p); err == nil {
			t.Fatalf("LoadUpatch(%q) expected error, got nil", p)
		}
	}

	// AttestRaw must reject flag injection and malformed nonces.
	for _, nonce := range []string{"--help", "-n", "a1b2c3d4", "zzzzzzzzzzzzzzzz", "0123456789abcdef --extra", ""} {
		if _, err := rt.AttestRaw(nonce); err == nil {
			t.Fatalf("AttestRaw(%q) expected error, got nil", nonce)
		}
	}

	// Only the single status --json call from Apply should have executed.
	calls := readCallLog(t, logPath)
	if !reflect.DeepEqual(calls, []string{"status --json"}) {
		t.Fatalf("calls = %v, want [status --json]", calls)
	}
}

func TestShirudoLoadUpatchAllowsLegitimateAbsolutePath(t *testing.T) {
	bin, logPath := writeFakeShirudo(t, `
if [ "$1" = "upatch" ] && [ "$2" = "load" ] && [ -n "$3" ]; then
  exit 0
fi
exit 1
`)
	rt := NewShirudo(WithShirudoBin(bin), WithNodeID("node-1"))
	absPath := filepath.Join(t.TempDir(), "patch-1.upatch")
	if err := rt.LoadUpatch(absPath); err != nil {
		t.Fatalf("LoadUpatch(%q) unexpected error: %v", absPath, err)
	}
	calls := readCallLog(t, logPath)
	if !reflect.DeepEqual(calls, []string{"upatch load " + absPath}) {
		t.Fatalf("calls = %v, want [upatch load %s]", calls, absPath)
	}
}

func TestShirudoOwnedStatePermissions(t *testing.T) {
	bin, _ := writeFakeShirudo(t, `
case "$1" in
  status)
    echo '{"status":"ok","upatches_loaded":[]}'
    exit 0
    ;;
  upatch)
    exit 0
    ;;
esac
exit 1
`)
	stateDir := filepath.Join(t.TempDir(), "state")
	upatchDir := t.TempDir()
	payload := []byte("patch-a-bytes")
	patchSHA := sha256Hex(payload)
	if err := os.WriteFile(filepath.Join(upatchDir, "patch-a.upatch"), payload, 0o644); err != nil {
		t.Fatalf("write patch-a.upatch: %v", err)
	}
	rt := NewShirudo(WithShirudoBin(bin), WithNodeID("node-1"), WithUpatchDir(upatchDir), WithStateDir(stateDir))
	if _, _, err := rt.Apply(types.DesiredState{Nodes: map[string][]string{"node-1": {"patch-a@sha256:" + patchSHA}}}); err != nil {
		t.Fatalf("Apply() error: %v", err)
	}

	dirInfo, err := os.Stat(stateDir)
	if err != nil {
		t.Fatalf("stat stateDir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("stateDir perm = %o, want 700", perm)
	}

	fileInfo, err := os.Stat(filepath.Join(stateDir, "owned.json"))
	if err != nil {
		t.Fatalf("stat owned.json: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("owned.json perm = %o, want 600", perm)
	}
}

func TestNewRuntimeSelection(t *testing.T) {
	t.Setenv("SHIRUDO_RUNTIME_BIN", "/custom/shirudo-runtime")

	for _, kind := range []string{"", "stub", "mock"} {
		rt, err := New(kind)
		if err != nil {
			t.Fatalf("New(%q) error: %v", kind, err)
		}
		if _, ok := rt.(*StubRuntime); !ok {
			t.Fatalf("New(%q) returned %T, want *StubRuntime", kind, rt)
		}
	}

	rt, err := New("shirudo")
	if err != nil {
		t.Fatalf("New(shirudo) error: %v", err)
	}
	sr, ok := rt.(*ShirudoRuntime)
	if !ok {
		t.Fatalf("New(shirudo) returned %T, want *ShirudoRuntime", rt)
	}
	if sr.bin != "/custom/shirudo-runtime" {
		t.Fatalf("ShirudoRuntime.bin = %q, want /custom/shirudo-runtime", sr.bin)
	}

	if _, err := New("invalid"); err == nil {
		t.Fatalf("New(invalid) expected error, got nil")
	}
}

func TestShirudoInventoryRolloutLabel(t *testing.T) {
	bin, _ := writeFakeShirudo(t, `
if [ "$1" = "status" ] && [ "$2" = "--json" ]; then
  echo '{"status":"ok","upatches_loaded":[],"hostname":"lab-vm-1"}'
  exit 0
fi
exit 1
`)

	t.Run("omitted when TREEWARD_ROLLOUT unset", func(t *testing.T) {
		t.Setenv("TREEWARD_ROLLOUT", "")
		rt := NewShirudo(WithShirudoBin(bin), WithNodeID("lab-vm-1"))
		nodes, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() error: %v", err)
		}
		if _, ok := nodes[0].Labels[types.LabelRollout]; ok {
			t.Fatalf("expected %s label to be omitted, got %+v", types.LabelRollout, nodes[0].Labels)
		}
	})

	t.Run("set from TREEWARD_ROLLOUT env", func(t *testing.T) {
		t.Setenv("TREEWARD_ROLLOUT", "canary")
		rt := NewShirudo(WithShirudoBin(bin), WithNodeID("lab-vm-1"))
		nodes, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() error: %v", err)
		}
		if got := nodes[0].Labels[types.LabelRollout]; got != types.RolloutCanary {
			t.Fatalf("label %s = %q, want %q", types.LabelRollout, got, types.RolloutCanary)
		}
	})

	t.Run("overridden via WithRollout option", func(t *testing.T) {
		t.Setenv("TREEWARD_ROLLOUT", "")
		rt := NewShirudo(WithShirudoBin(bin), WithNodeID("lab-vm-1"), WithRollout("canary"))
		nodes, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() error: %v", err)
		}
		if got := nodes[0].Labels[types.LabelRollout]; got != types.RolloutCanary {
			t.Fatalf("label %s = %q, want %q", types.LabelRollout, got, types.RolloutCanary)
		}
	})
}

func TestParseDesiredUpatch(t *testing.T) {
	validHex := "cda9fc07e4acdbabd07acd6e439499db51a3968f147630eb09a71f96dc405c7f"
	upperHex := strings.ToUpper(validHex)

	t.Run("valid", func(t *testing.T) {
		spec, err := ParseDesiredUpatch("app-sandbox@sha256:" + validHex)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if spec.Name != "app-sandbox" || spec.SHA256 != validHex {
			t.Fatalf("got %+v, want name=app-sandbox sha=%s", spec, validHex)
		}
	})

	t.Run("valid uppercase hex normalized", func(t *testing.T) {
		spec, err := ParseDesiredUpatch("app-sandbox@sha256:" + upperHex)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if spec.SHA256 != validHex {
			t.Fatalf("got sha=%q, want lowercase %q", spec.SHA256, validHex)
		}
	})

	badCases := []struct {
		name  string
		input string
	}{
		{"empty", ""},
		{"legacy plain digest", "sha256:" + validHex},
		{"bare name", "app-sandbox"},
		{"bare artifact id", "art_c5b7c4a8d19d41b9"},
		{"missing sha256 prefix", "app-sandbox@" + validHex},
		{"bad name traversal", "../evil@sha256:" + validHex},
		{"bad name leading dash", "-evil@sha256:" + validHex},
		{"bad name slash", "a/b@sha256:" + validHex},
		{"bad name space", "app sandbox@sha256:" + validHex},
		{"empty name", "@sha256:" + validHex},
		{"short sha", "app-sandbox@sha256:abcd"},
		{"long sha", "app-sandbox@sha256:" + validHex + "00"},
		{"non-hex sha", "app-sandbox@sha256:" + strings.Repeat("z", 64)},
		{"extra at", "app@sandbox@sha256:" + validHex},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if spec, err := ParseDesiredUpatch(tc.input); err == nil {
				t.Fatalf("ParseDesiredUpatch(%q) = %+v, want error", tc.input, spec)
			}
		})
	}
}

func TestShirudoDownloadAndVerify(t *testing.T) {
	goodPayload := []byte("valid-signed-upatch-payload-bytes")
	goodSHA := sha256Hex(goodPayload)
	badSHA := strings.Repeat("a", 64)
	missingSHA := strings.Repeat("b", 64)

	var gotAuth string
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		gotAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/v1/upatches/" + goodSHA:
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("x-upatch-sha256", goodSHA)
			_, _ = w.Write(goodPayload)
		case "/v1/upatches/" + badSHA:
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("corrupted-bytes"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	bin, logPath := writeFakeShirudo(t, `
case "$1" in
  status)
    echo '{"status":"ok","upatches_loaded":[]}'
    exit 0
    ;;
  upatch)
    if [ "$2" = "load" ] && [ -n "$3" ]; then
      exit 0
    fi
    ;;
esac
echo "unexpected args: $@" >&2
exit 1
`)

	upatchDir := t.TempDir()
	stateDir := t.TempDir()
	rt := NewShirudo(
		WithShirudoBin(bin),
		WithNodeID("node-1"),
		WithUpatchDir(upatchDir),
		WithStateDir(stateDir),
		WithConnectorURL(srv.URL),
		WithLocalToken("test-local-token"),
	)

	desired := types.DesiredState{
		Nodes: map[string][]string{
			"node-1": {
				"app-sandbox@sha256:" + goodSHA,
				"bad-sha@sha256:" + badSHA,
				"missing-patch@sha256:" + missingSHA,
				"sha256:" + goodSHA, // legacy plain digest rejected
			},
		},
	}

	loaded, errs, err := rt.Apply(desired)
	if err != nil {
		t.Fatalf("Apply() top-level error: %v", err)
	}
	if gotAuth != "Bearer test-local-token" {
		t.Fatalf("Authorization = %q, want Bearer test-local-token", gotAuth)
	}
	if !reflect.DeepEqual(loaded["node-1"], []string{"app-sandbox"}) {
		t.Fatalf("loaded[node-1] = %v, want [app-sandbox]", loaded["node-1"])
	}
	if len(errs["node-1"]) != 3 {
		t.Fatalf("len(errs[node-1]) = %d, want 3 (errs=%v)", len(errs["node-1"]), errs["node-1"])
	}

	// Verify good file exists with 0644 and matching contents.
	goodPath := filepath.Join(upatchDir, "app-sandbox.upatch")
	info, err := os.Stat(goodPath)
	if err != nil {
		t.Fatalf("stat %q: %v", goodPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Fatalf("perm = %o, want 644", perm)
	}
	b, err := os.ReadFile(goodPath)
	if err != nil || string(b) != string(goodPayload) {
		t.Fatalf("read %q = %q (%v), want %q", goodPath, string(b), err, string(goodPayload))
	}

	// Verify no temp files were left behind on bad sha / 404.
	entries, err := os.ReadDir(upatchDir)
	if err != nil {
		t.Fatalf("readdir %q: %v", upatchDir, err)
	}
	if len(entries) != 1 || entries[0].Name() != "app-sandbox.upatch" {
		t.Fatalf("unexpected files in upatchDir: %v", entries)
	}

	// Verify only app-sandbox was loaded via shirudo-runtime.
	calls := readCallLog(t, logPath)
	wantCalls := []string{
		"status --json",
		"upatch load " + goodPath,
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("calls = %v, want %v", calls, wantCalls)
	}

	// Verify owned.json persisted as JSON object with name -> sha.
	ownedBytes, err := os.ReadFile(filepath.Join(stateDir, "owned.json"))
	if err != nil {
		t.Fatalf("read owned.json: %v", err)
	}
	var ownedMap map[string]string
	if err := json.Unmarshal(ownedBytes, &ownedMap); err != nil {
		t.Fatalf("unmarshal owned.json: %v (%s)", err, string(ownedBytes))
	}
	if ownedMap["app-sandbox"] != goodSHA {
		t.Fatalf("owned[app-sandbox] = %q, want %q", ownedMap["app-sandbox"], goodSHA)
	}

	// Second call with cached file should not hit HTTP again.
	hitsBefore := hits
	if err := rt.ensureUpatchFile(goodPath, goodSHA); err != nil {
		t.Fatalf("ensureUpatchFile cached error: %v", err)
	}
	if hits != hitsBefore {
		t.Fatalf("expected cached file to skip HTTP download, hits %d -> %d", hitsBefore, hits)
	}
}

func TestShirudoUnloadDirectiveDownload(t *testing.T) {
	payloadSHA := sha256Hex([]byte("original-payload"))
	unloadBytes := []byte("signed-unload-directive-bytes")
	unloadSHA := sha256Hex(unloadBytes)

	var gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/v1/upatches/"+payloadSHA+"/unload" {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("x-upatch-sha256", unloadSHA)
			_, _ = w.Write(unloadBytes)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	bin, logPath := writeFakeShirudo(t, `
case "$1" in
  status)
    echo '{"status":"ok","upatches_loaded":["app-sandbox"]}'
    exit 0
    ;;
  upatch)
    if [ "$2" = "unload" ] && [ -n "$3" ]; then
      exit 0
    fi
    ;;
esac
echo "unexpected args: $@" >&2
exit 1
`)

	upatchDir := t.TempDir()
	stateDir := t.TempDir()
	ownedJSON, _ := json.Marshal(map[string]string{"app-sandbox": payloadSHA})
	if err := os.WriteFile(filepath.Join(stateDir, "owned.json"), ownedJSON, 0o600); err != nil {
		t.Fatalf("write owned.json: %v", err)
	}

	rt := NewShirudo(
		WithShirudoBin(bin),
		WithNodeID("node-1"),
		WithUpatchDir(upatchDir),
		WithStateDir(stateDir),
		WithConnectorURL(srv.URL),
		WithLocalToken("unload-token"),
	)

	loaded, errs, err := rt.Apply(types.DesiredState{
		Nodes: map[string][]string{"node-1": {}},
	})
	if err != nil {
		t.Fatalf("Apply() error: %v", err)
	}
	if len(errs) != 0 {
		t.Fatalf("Apply() errs = %v, want empty", errs)
	}
	if len(loaded["node-1"]) != 0 {
		t.Fatalf("loaded[node-1] = %v, want empty", loaded["node-1"])
	}
	if gotPath != "/v1/upatches/"+payloadSHA+"/unload" {
		t.Fatalf("download path = %q, want /v1/upatches/%s/unload", gotPath, payloadSHA)
	}
	if gotAuth != "Bearer unload-token" {
		t.Fatalf("Authorization = %q, want Bearer unload-token", gotAuth)
	}

	directivePath := filepath.Join(upatchDir, "app-sandbox.unload.upatch")
	calls := readCallLog(t, logPath)
	wantCalls := []string{
		"status --json",
		"upatch unload " + directivePath,
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("calls = %v, want %v", calls, wantCalls)
	}
}

func TestShirudoOwnedStateMigration(t *testing.T) {
	var httpHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits++
		http.NotFound(w, r)
	}))
	defer srv.Close()

	bin, logPath := writeFakeShirudo(t, `
case "$1" in
  status)
    echo '{"status":"ok","upatches_loaded":["legacy-patch","keep-patch"]}'
    exit 0
    ;;
  upatch)
    echo "should not be called" >&2
    exit 1
    ;;
esac
exit 1
`)

	upatchDir := t.TempDir()
	stateDir := t.TempDir()
	// Legacy string-list owned.json
	if err := os.WriteFile(filepath.Join(stateDir, "owned.json"), []byte(`["legacy-patch","keep-patch"]`), 0o600); err != nil {
		t.Fatalf("write legacy owned.json: %v", err)
	}

	keepSHA := sha256Hex([]byte("keep-patch"))
	rt := NewShirudo(
		WithShirudoBin(bin),
		WithNodeID("node-1"),
		WithUpatchDir(upatchDir),
		WithStateDir(stateDir),
		WithConnectorURL(srv.URL),
	)

	loaded, errs, err := rt.Apply(types.DesiredState{
		Nodes: map[string][]string{
			"node-1": {"keep-patch@sha256:" + keepSHA},
		},
	})
	if err != nil {
		t.Fatalf("Apply() error: %v", err)
	}
	if httpHits != 0 {
		t.Fatalf("expected 0 HTTP hits for legacy entry without sha, got %d", httpHits)
	}
	if len(errs["node-1"]) != 1 || !strings.Contains(errs["node-1"][0], "no recorded sha256") {
		t.Fatalf("errs[node-1] = %v, want no recorded sha256 error", errs["node-1"])
	}
	if !reflect.DeepEqual(loaded["node-1"], []string{"keep-patch", "legacy-patch"}) {
		t.Fatalf("loaded[node-1] = %v, want [keep-patch legacy-patch]", loaded["node-1"])
	}

	// Verify owned.json was migrated to JSON object format.
	ownedBytes, err := os.ReadFile(filepath.Join(stateDir, "owned.json"))
	if err != nil {
		t.Fatalf("read owned.json: %v", err)
	}
	var ownedMap map[string]string
	if err := json.Unmarshal(ownedBytes, &ownedMap); err != nil {
		t.Fatalf("unmarshal migrated owned.json: %v (%s)", err, string(ownedBytes))
	}
	if ownedMap["keep-patch"] != keepSHA {
		t.Fatalf("owned[keep-patch] = %q, want %q", ownedMap["keep-patch"], keepSHA)
	}
	if sha, ok := ownedMap["legacy-patch"]; !ok || sha != "" {
		t.Fatalf("owned[legacy-patch] = (%q, %v), want (\"\", true)", sha, ok)
	}

	calls := readCallLog(t, logPath)
	if !reflect.DeepEqual(calls, []string{"status --json"}) {
		t.Fatalf("calls = %v, want [status --json]", calls)
	}
}

func TestShirudoInventoryTPMNvWriterFromEventlog(t *testing.T) {
	rsa2048Hex := strings.Repeat("ab", 256) // 256 bytes = 512 hex chars
	rsa3072Hex := strings.Repeat("cd", 384) // 384 bytes = 768 hex chars

	cases := []struct {
		name       string
		statusJSON string
		eventlog   string
		wantLabel  string
	}{
		{
			name:       "rsa2048-fallback from eventlog via assets.root",
			statusJSON: `{"status":"ok","upatches_loaded":[],"tpm":{"reachable":true,"nv_name":"000bnew"},"assets":{"root":"__ROOT__","eventlog":true}}`,
			eventlog:   `{"type":"init","boot_id":"boot-1","nv_name":"000bnew","nv_writer_public":"` + rsa2048Hex + `"}` + "\n",
			wantLabel:  types.TPMNvWriterRSA2048Fallback,
		},
		{
			name:       "rsa3072 from eventlog via assets.root",
			statusJSON: `{"status":"ok","upatches_loaded":[],"tpm":{"reachable":true,"nv_name":"000b3072"},"assets":{"root":"__ROOT__","eventlog":true}}`,
			eventlog:   `{"type":"init","boot_id":"boot-2","nv_name":"000b3072","nv_writer_public":"` + rsa3072Hex + `"}` + "\n",
			wantLabel:  types.TPMNvWriterRSA3072,
		},
		{
			name:       "multi-boot eventlog matches current tpm.nv_name",
			statusJSON: `{"status":"ok","upatches_loaded":[],"tpm":{"reachable":true,"nv_name":"000bcurr"},"assets":{"root":"__ROOT__","eventlog":true}}`,
			eventlog: strings.Join([]string{
				`{"type":"init","boot_id":"boot-old","nv_name":"000bold","nv_writer_public":"` + rsa3072Hex + `"}`,
				`{"type":"init","boot_id":"boot-curr","nv_name":"000bcurr","nv_writer_public":"` + rsa2048Hex + `"}`,
				`{"type":"extend","boot_id":"boot-curr","nv_name":"000bcurr"}`,
			}, "\n") + "\n",
			wantLabel: types.TPMNvWriterRSA2048Fallback,
		},
		{
			name:       "direct tpm.nv_writer_public in status json",
			statusJSON: `{"status":"ok","upatches_loaded":[],"tpm":{"reachable":true,"nv_writer_public":"` + rsa2048Hex + `"}}`,
			eventlog:   "",
			wantLabel:  types.TPMNvWriterRSA2048Fallback,
		},
		{
			name:       "direct tpm.nv_writer_public_len 384 in status json",
			statusJSON: `{"status":"ok","upatches_loaded":[],"tpm":{"reachable":true,"nv_writer_public_len":384}}`,
			eventlog:   "",
			wantLabel:  types.TPMNvWriterRSA3072,
		},
		{
			name:       "unknown key length omits label",
			statusJSON: `{"status":"ok","upatches_loaded":[],"tpm":{"reachable":true,"nv_name":"000bweird"},"assets":{"root":"__ROOT__","eventlog":true}}`,
			eventlog:   `{"type":"init","boot_id":"boot-3","nv_name":"000bweird","nv_writer_public":"` + strings.Repeat("ef", 128) + `"}` + "\n",
			wantLabel:  "",
		},
		{
			name:       "missing eventlog omits label",
			statusJSON: `{"status":"ok","upatches_loaded":[],"assets":{"root":"__ROOT__","eventlog":false}}`,
			eventlog:   "",
			wantLabel:  "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			if tc.eventlog != "" {
				if err := os.WriteFile(filepath.Join(rootDir, "eventlog"), []byte(tc.eventlog), 0o600); err != nil {
					t.Fatalf("write eventlog: %v", err)
				}
			}
			statusBody := strings.ReplaceAll(tc.statusJSON, "__ROOT__", rootDir)
			bin, _ := writeFakeShirudo(t, "cat <<'JSON'\n"+statusBody+"\nJSON\n")

			rt := NewShirudo(WithShirudoBin(bin), WithNodeID("node-tpm"))
			nodes, err := rt.Inventory()
			if err != nil {
				t.Fatalf("Inventory() error: %v", err)
			}
			if len(nodes) != 1 {
				t.Fatalf("len(nodes) = %d, want 1", len(nodes))
			}
			got, exists := nodes[0].Labels[types.LabelTPMNvWriter]
			if tc.wantLabel == "" {
				if exists {
					t.Fatalf("label %s = %q, want omitted", types.LabelTPMNvWriter, got)
				}
			} else if got != tc.wantLabel {
				t.Fatalf("label %s = %q, want %q", types.LabelTPMNvWriter, got, tc.wantLabel)
			}
		})
	}
}

func TestShirudoInventoryExtraLabelsAndRecipe(t *testing.T) {
	bin, _ := writeFakeShirudo(t, `
if [ "$1" = "status" ] && [ "$2" = "--json" ]; then
  echo '{"status":"ok","upatches_loaded":[],"hostname":"lab-vm-1","arch":"amd64"}'
  exit 0
fi
exit 1
`)

	t.Run("comma-separated TREEWARD_LABELS", func(t *testing.T) {
		t.Setenv("TREEWARD_LABELS", "treeward.ai/recipe=cve-2026-31431, app=af-alg-demo , env=lab")
		t.Setenv("TREEWARD_RECIPE", "")
		t.Setenv("TREEWARD_ROLLOUT", "")

		rt := NewShirudo(WithShirudoBin(bin), WithNodeID("lab-vm-1"))
		nodes, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() error: %v", err)
		}
		lbl := nodes[0].Labels
		if lbl[types.LabelRecipe] != "cve-2026-31431" || lbl["app"] != "af-alg-demo" || lbl["env"] != "lab" {
			t.Fatalf("unexpected labels: %+v", lbl)
		}
		if lbl["kubernetes.io/hostname"] != "lab-vm-1" || lbl["kubernetes.io/arch"] != "amd64" || lbl["treeward.ai/runtime"] != "shirudo" {
			t.Fatalf("missing authoritative labels: %+v", lbl)
		}
	})

	t.Run("JSON TREEWARD_LABELS", func(t *testing.T) {
		t.Setenv("TREEWARD_LABELS", `  {"app":"vuln-java","env":"prod","team.example.com/owner":"secops"}  `)
		t.Setenv("TREEWARD_RECIPE", "")
		t.Setenv("TREEWARD_ROLLOUT", "")

		rt := NewShirudo(WithShirudoBin(bin), WithNodeID("lab-vm-1"))
		nodes, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() error: %v", err)
		}
		lbl := nodes[0].Labels
		if lbl["app"] != "vuln-java" || lbl["env"] != "prod" || lbl["team.example.com/owner"] != "secops" {
			t.Fatalf("unexpected JSON labels: %+v", lbl)
		}
	})

	t.Run("TREEWARD_RECIPE sets treeward.ai/recipe and wins over TREEWARD_LABELS", func(t *testing.T) {
		t.Setenv("TREEWARD_LABELS", "treeward.ai/recipe=from-labels,app=nginx")
		t.Setenv("TREEWARD_RECIPE", "  cve-2026-123007  ")
		t.Setenv("TREEWARD_ROLLOUT", "")

		rt := NewShirudo(WithShirudoBin(bin), WithNodeID("lab-vm-1"))
		nodes, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() error: %v", err)
		}
		lbl := nodes[0].Labels
		if got := lbl[types.LabelRecipe]; got != "cve-2026-123007" {
			t.Fatalf("label %s = %q, want cve-2026-123007", types.LabelRecipe, got)
		}
		if got := lbl["app"]; got != "nginx" {
			t.Fatalf("label app = %q, want nginx", got)
		}
	})

	t.Run("WithLabels and WithRecipe options override env and isolate caller map mutations", func(t *testing.T) {
		t.Setenv("TREEWARD_LABELS", "app=from-env,tier=backend")
		t.Setenv("TREEWARD_RECIPE", "cve-2026-31431")
		t.Setenv("TREEWARD_ROLLOUT", "")

		callerMap := map[string]string{
			"app":             "from-opt",
			types.LabelRecipe: "cve-from-withlabels",
		}
		rt := NewShirudo(
			WithShirudoBin(bin),
			WithNodeID("lab-vm-1"),
			WithLabels(callerMap),
			WithRecipe("cve-2026-114938"),
		)
		// Mutate caller's input map after NewShirudo; runtime must not be affected.
		callerMap["app"] = "mutated-caller"

		nodes1, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() #1 error: %v", err)
		}
		if nodes1[0].Labels["app"] != "from-opt" || nodes1[0].Labels["tier"] != "backend" {
			t.Fatalf("unexpected merged labels: %+v", nodes1[0].Labels)
		}
		if nodes1[0].Labels[types.LabelRecipe] != "cve-2026-114938" {
			t.Fatalf("label %s = %q, want cve-2026-114938", types.LabelRecipe, nodes1[0].Labels[types.LabelRecipe])
		}

		// Mutate returned Node.Labels map; subsequent Inventory() call must return fresh uncorrupted copy.
		nodes1[0].Labels["app"] = "corrupted"
		nodes1[0].Labels["kubernetes.io/hostname"] = "spoofed-host"
		delete(nodes1[0].Labels, "tier")

		nodes2, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() #2 error: %v", err)
		}
		if nodes2[0].Labels["app"] != "from-opt" || nodes2[0].Labels["tier"] != "backend" || nodes2[0].Labels["kubernetes.io/hostname"] != "lab-vm-1" {
			t.Fatalf("Inventory() #2 state was corrupted by caller mutation: %+v", nodes2[0].Labels)
		}

		// Explicit WithLabels after TREEWARD_RECIPE overrides treeward.ai/recipe too.
		rtOverride := NewShirudo(
			WithShirudoBin(bin),
			WithNodeID("lab-vm-1"),
			WithLabels(map[string]string{types.LabelRecipe: "cve-2026-99999"}),
		)
		nodesOverride, err := rtOverride.Inventory()
		if err != nil {
			t.Fatalf("Inventory() override error: %v", err)
		}
		if got := nodesOverride[0].Labels[types.LabelRecipe]; got != "cve-2026-99999" {
			t.Fatalf("label %s = %q, want cve-2026-99999", types.LabelRecipe, got)
		}
	})

	t.Run("malformed entries skipped and reserved or authoritative keys protected from spoofing", func(t *testing.T) {
		t.Setenv("TREEWARD_LABELS", strings.Join([]string{
			"good=valid-val",
			"missing_equals",
			"=empty-key",
			"empty-val=",
			"bad key=val",
			"UPPER_PREFIX/name=val",
			"a/b/c=val",
			"key=-leading-dash",
			"key=" + strings.Repeat("x", 64),
			"kubernetes.io/hostname=spoofed-host",
			"kubernetes.io/arch=arm64",
			"node.kubernetes.io/instance-type=spoofed-type",
			"k8s.io/cluster=spoofed",
			"treeward.ai/tpm-nv-writer=rsa3072",
			"treeward.ai/runtime=fake-runtime",
			"shirudo.io/status=tampered",
			"treeward.ai/rollout=canary",
		}, ","))
		t.Setenv("TREEWARD_RECIPE", "bad recipe with spaces!")
		t.Setenv("TREEWARD_ROLLOUT", "prod")

		rt := NewShirudo(
			WithShirudoBin(bin),
			WithNodeID("lab-vm-1"),
			WithEventlogPath(filepath.Join(t.TempDir(), "nonexistent-eventlog")),
		)
		nodes, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() error: %v", err)
		}
		lbl := nodes[0].Labels
		if lbl["good"] != "valid-val" {
			t.Fatalf("expected valid entry good=valid-val to survive, got %+v", lbl)
		}
		if lbl["kubernetes.io/hostname"] != "lab-vm-1" {
			t.Fatalf("kubernetes.io/hostname spoofed: %q", lbl["kubernetes.io/hostname"])
		}
		if lbl["kubernetes.io/arch"] != "amd64" {
			t.Fatalf("kubernetes.io/arch spoofed: %q", lbl["kubernetes.io/arch"])
		}
		if _, exists := lbl["node.kubernetes.io/instance-type"]; exists {
			t.Fatalf("reserved prefix node.kubernetes.io/* should be blocked: %+v", lbl)
		}
		if _, exists := lbl["k8s.io/cluster"]; exists {
			t.Fatalf("reserved prefix k8s.io/* should be blocked: %+v", lbl)
		}
		if _, exists := lbl[types.LabelTPMNvWriter]; exists {
			t.Fatalf("%s must not be spoofable via TREEWARD_LABELS: %+v", types.LabelTPMNvWriter, lbl)
		}
		if lbl["treeward.ai/runtime"] != "shirudo" {
			t.Fatalf("treeward.ai/runtime spoofed: %q", lbl["treeward.ai/runtime"])
		}
		if lbl["shirudo.io/status"] != "ok" {
			t.Fatalf("shirudo.io/status spoofed: %q", lbl["shirudo.io/status"])
		}
		if lbl[types.LabelRollout] != "prod" {
			t.Fatalf("treeward.ai/rollout = %q, want prod (must not be overwritten by TREEWARD_LABELS)", lbl[types.LabelRollout])
		}
		if _, exists := lbl[types.LabelRecipe]; exists {
			t.Fatalf("invalid TREEWARD_RECIPE should have been skipped: %+v", lbl)
		}
	})

	t.Run("malformed JSON and non-string JSON values do not crash agent", func(t *testing.T) {
		t.Setenv("TREEWARD_LABELS", `{"broken":`)
		rtBad := NewShirudo(WithShirudoBin(bin), WithNodeID("lab-vm-1"))
		nodesBad, err := rtBad.Inventory()
		if err != nil {
			t.Fatalf("Inventory() with broken JSON failed: %v", err)
		}
		if nodesBad[0].Labels["treeward.ai/runtime"] != "shirudo" {
			t.Fatalf("unexpected labels on broken JSON: %+v", nodesBad[0].Labels)
		}

		t.Setenv("TREEWARD_LABELS", `{"valid":"yes","num":42,"empty":"","kubernetes.io/hostname":"bad"}`)
		rtMixed := NewShirudo(WithShirudoBin(bin), WithNodeID("lab-vm-1"))
		nodesMixed, err := rtMixed.Inventory()
		if err != nil {
			t.Fatalf("Inventory() with mixed JSON failed: %v", err)
		}
		if nodesMixed[0].Labels["valid"] != "yes" {
			t.Fatalf("expected valid=yes, got %+v", nodesMixed[0].Labels)
		}
		if _, exists := nodesMixed[0].Labels["num"]; exists {
			t.Fatalf("non-string JSON label should be skipped: %+v", nodesMixed[0].Labels)
		}
		if nodesMixed[0].Labels["kubernetes.io/hostname"] != "lab-vm-1" {
			t.Fatalf("kubernetes.io/hostname spoofed via JSON: %+v", nodesMixed[0].Labels)
		}
	})
}

func TestShirudoShieldHitsStatusAndTelemetryFiles(t *testing.T) {
	t.Run("extracts object hit counters from shirudo status --json while preserving upatches_loaded", func(t *testing.T) {
		bin, _ := writeFakeShirudo(t, `
if [ "$1" = "status" ] && [ "$2" = "--json" ]; then
  cat <<'JSON'
{
  "status": "ok",
  "upatches_loaded": [
    {
      "name": "nginx-worker-noexec",
      "location": "lsm/bprm_check_security",
      "blocked": 7,
      "last_blocked_at": "2026-11-29T01:02:03Z",
      "last_detail": "blocked execve /bin/sh (comm=nginx)"
    },
    {
      "name": "java-base64",
      "location": "java",
      "denied": 3,
      "lastBlockedAt": "2026-11-29T01:05:00Z",
      "lastDetail": "Rejected Base64 x64 tail-underflow candidate"
    },
    {
      "name": "cve-2026-31431-af-alg-block",
      "location": "lsm/socket_create",
      "hits": 2
    },
    {
      "name": "quiet-shield",
      "location": "lsm/file_open",
      "n_maps": 1
    }
  ],
  "kernel": "6.8.0-shirudo",
  "arch": "amd64",
  "hostname": "lab-vm-1"
}
JSON
  exit 0
fi
exit 1
`)
		stateDir := t.TempDir()
		rt := NewShirudo(
			WithShirudoBin(bin),
			WithNodeID("lab-vm-1"),
			WithStateDir(stateDir),
			withFallbackHitsPath(filepath.Join(stateDir, "missing-fallback.json")),
		)

		nodes, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() error: %v", err)
		}
		gotLoaded := nodes[0].Loaded
		wantLoaded := []string{"nginx-worker-noexec", "java-base64", "cve-2026-31431-af-alg-block", "quiet-shield"}
		if !reflect.DeepEqual(gotLoaded, wantLoaded) {
			t.Fatalf("Loaded = %v, want %v", gotLoaded, wantLoaded)
		}

		wantHits := map[string]types.ShieldHitStat{
			"nginx-worker-noexec": {
				Blocked:       7,
				LastBlockedAt: "2026-11-29T01:02:03Z",
				LastDetail:    "blocked execve /bin/sh (comm=nginx)",
			},
			"java-base64": {
				Blocked:       3,
				LastBlockedAt: "2026-11-29T01:05:00Z",
				LastDetail:    "Rejected Base64 x64 tail-underflow candidate",
			},
			"cve-2026-31431-af-alg-block": {
				Blocked: 2,
			},
		}
		if !reflect.DeepEqual(nodes[0].ShieldHits, wantHits) {
			t.Fatalf("ShieldHits = %+v, want %+v", nodes[0].ShieldHits, wantHits)
		}

		// Mutating the returned map must not affect subsequent Inventory() calls.
		nodes[0].ShieldHits["nginx-worker-noexec"] = types.ShieldHitStat{Blocked: 999}
		nodes2, err := rt.Inventory()
		if err != nil {
			t.Fatalf("second Inventory() error: %v", err)
		}
		if nodes2[0].ShieldHits["nginx-worker-noexec"].Blocked != 7 {
			t.Fatalf("Inventory() did not return a fresh ShieldHits copy: %+v", nodes2[0].ShieldHits)
		}
	})

	plainBin, _ := writeFakeShirudo(t, `
if [ "$1" = "status" ] && [ "$2" = "--json" ]; then
  echo '{"status":"ok","upatches_loaded":["nginx-worker-noexec","java-base64"],"kernel":"6.8.0","arch":"amd64","hostname":"vm-1"}'
  exit 0
fi
exit 1
`)

	t.Run("missing telemetry file is silently ignored", func(t *testing.T) {
		dir := t.TempDir()
		rt := NewShirudo(
			WithShirudoBin(plainBin),
			WithNodeID("vm-1"),
			WithStateDir(dir),
			withFallbackHitsPath(filepath.Join(dir, "nonexistent-run-hits.json")),
		)
		nodes, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() error: %v", err)
		}
		if len(nodes[0].ShieldHits) != 0 {
			t.Fatalf("expected nil/empty ShieldHits when file missing, got %+v", nodes[0].ShieldHits)
		}
	})

	t.Run("parses JSON map, upatches wrapper, and fallback path", func(t *testing.T) {
		stateDir := t.TempDir()
		fallbackPath := filepath.Join(t.TempDir(), "run-hits.json")
		if err := os.WriteFile(fallbackPath, []byte(`{
			"upatches": {
				"nginx-worker-noexec": 4,
				"java-base64": {
					"blocked": 9,
					"lastBlockedAt": "2026-11-29T02:10:00Z",
					"lastDetail": "Rejected Base64 x64 tail-underflow candidate"
				}
			}
		}`), 0o644); err != nil {
			t.Fatalf("write fallback hits: %v", err)
		}

		rt := NewShirudo(
			WithShirudoBin(plainBin),
			WithNodeID("vm-1"),
			WithStateDir(stateDir),
			withFallbackHitsPath(fallbackPath),
		)
		nodes, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() error: %v", err)
		}
		want := map[string]types.ShieldHitStat{
			"nginx-worker-noexec": {Blocked: 4},
			"java-base64": {
				Blocked:       9,
				LastBlockedAt: "2026-11-29T02:10:00Z",
				LastDetail:    "Rejected Base64 x64 tail-underflow candidate",
			},
		}
		if !reflect.DeepEqual(nodes[0].ShieldHits, want) {
			t.Fatalf("ShieldHits from fallback = %+v, want %+v", nodes[0].ShieldHits, want)
		}

		// Writing <stateDir>/shield_hits.json takes precedence over fallback.
		stateHits := filepath.Join(stateDir, "shield_hits.json")
		if err := os.WriteFile(stateHits, []byte(`{"nginx-worker-noexec": 12}`), 0o644); err != nil {
			t.Fatalf("write stateDir shield_hits.json: %v", err)
		}
		nodes2, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() with stateDir file error: %v", err)
		}
		if nodes2[0].ShieldHits["nginx-worker-noexec"].Blocked != 12 || len(nodes2[0].ShieldHits) != 1 {
			t.Fatalf("expected stateDir shield_hits.json to win, got %+v", nodes2[0].ShieldHits)
		}
	})

	t.Run("parses single-line and multi-line JSONL events via SHIRUDO_HITS_PATH and WithHitsPath", func(t *testing.T) {
		jsonlPath := filepath.Join(t.TempDir(), "events.jsonl")
		// Single line first
		if err := os.WriteFile(jsonlPath, []byte(`{"upatch":"nginx-worker-noexec","blocked":1,"at":"2026-11-29T03:00:00Z","detail":"blocked execve /bin/sh (comm=nginx)"}`+"\n"), 0o644); err != nil {
			t.Fatalf("write single-line jsonl: %v", err)
		}
		t.Setenv("SHIRUDO_HITS_PATH", jsonlPath)
		rt := NewShirudo(WithShirudoBin(plainBin), WithNodeID("vm-1"))
		nodes, err := rt.Inventory()
		if err != nil {
			t.Fatalf("Inventory() single-line jsonl error: %v", err)
		}
		if nodes[0].ShieldHits["nginx-worker-noexec"].Blocked != 1 {
			t.Fatalf("single-line jsonl ShieldHits = %+v", nodes[0].ShieldHits)
		}

		// Append additional JSONL events
		multi := strings.Join([]string{
			`{"upatch":"nginx-worker-noexec","blocked":1,"at":"2026-11-29T03:00:00Z","detail":"blocked execve /bin/sh (comm=nginx)"}`,
			`{"upatch":"nginx-worker-noexec","blocked":2,"at":"2026-11-29T03:01:10Z","detail":"blocked execve /usr/bin/curl (comm=nginx)"}`,
			`{"upatch":"java-base64","at":"2026-11-29T03:02:00Z","detail":"Rejected Base64 x64 tail-underflow candidate"}`,
			"",
		}, "\n")
		if err := os.WriteFile(jsonlPath, []byte(multi), 0o644); err != nil {
			t.Fatalf("write multi-line jsonl: %v", err)
		}
		rtExplicit := NewShirudo(WithShirudoBin(plainBin), WithNodeID("vm-1"), WithHitsPath(jsonlPath))
		nodes2, err := rtExplicit.Inventory()
		if err != nil {
			t.Fatalf("Inventory() multi-line jsonl error: %v", err)
		}
		want := map[string]types.ShieldHitStat{
			"nginx-worker-noexec": {
				Blocked:       3,
				LastBlockedAt: "2026-11-29T03:01:10Z",
				LastDetail:    "blocked execve /usr/bin/curl (comm=nginx)",
			},
			"java-base64": {
				Blocked:       1,
				LastBlockedAt: "2026-11-29T03:02:00Z",
				LastDetail:    "Rejected Base64 x64 tail-underflow candidate",
			},
		}
		if !reflect.DeepEqual(nodes2[0].ShieldHits, want) {
			t.Fatalf("multi-line jsonl ShieldHits = %+v, want %+v", nodes2[0].ShieldHits, want)
		}
	})

	t.Run("malformed and oversized telemetry files log once without failing Inventory", func(t *testing.T) {
		badPath := filepath.Join(t.TempDir(), "corrupt.json")
		if err := os.WriteFile(badPath, []byte(`{not valid json`), 0o644); err != nil {
			t.Fatalf("write corrupt hits: %v", err)
		}

		var logBuf bytes.Buffer
		origOut := log.Writer()
		log.SetOutput(&logBuf)
		defer log.SetOutput(origOut)

		rt := NewShirudo(WithShirudoBin(plainBin), WithNodeID("vm-1"), WithHitsPath(badPath))
		for i := 0; i < 3; i++ {
			nodes, err := rt.Inventory()
			if err != nil {
				t.Fatalf("Inventory() call %d failed on malformed hits file: %v", i+1, err)
			}
			if len(nodes[0].ShieldHits) != 0 {
				t.Fatalf("expected empty ShieldHits on malformed file, got %+v", nodes[0].ShieldHits)
			}
		}
		if count := strings.Count(logBuf.String(), badPath); count != 1 {
			t.Fatalf("expected malformed hits file to be logged once, got %d logs: %q", count, logBuf.String())
		}

		// Oversized (> 1 MiB) file must also be bounded and ignored without failing Inventory.
		hugePath := filepath.Join(t.TempDir(), "huge.json")
		if err := os.WriteFile(hugePath, bytes.Repeat([]byte("a"), maxHitsFileBytes+64), 0o644); err != nil {
			t.Fatalf("write huge hits: %v", err)
		}
		rtHuge := NewShirudo(WithShirudoBin(plainBin), WithNodeID("vm-1"), WithHitsPath(hugePath))
		nodesHuge, err := rtHuge.Inventory()
		if err != nil {
			t.Fatalf("Inventory() failed on oversized hits file: %v", err)
		}
		if len(nodesHuge[0].ShieldHits) != 0 {
			t.Fatalf("expected empty ShieldHits on oversized file, got %+v", nodesHuge[0].ShieldHits)
		}
	})
}
