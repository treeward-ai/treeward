package packaging_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to determine caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), ".."))
}

type installEnvFixture struct {
	rootDir       string
	binDir        string
	osReleasePath string
	tpmDevicePath string
	efivarsDir    string
	systemdRunDir string
	grubDir       string
	grubDefault   string
	extraEnv      []string
}

func newValidInstallFixture(t *testing.T) *installEnvFixture {
	t.Helper()
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	writeStub := func(name, body string) {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	writeStub("id", "echo 0")
	writeStub("dpkg", "echo amd64")
	writeStub("uname", "echo x86_64")
	writeStub("mokutil", "echo 'SecureBoot disabled'")

	osRelease := filepath.Join(tmp, "os-release")
	if err := os.WriteFile(osRelease, []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tpmDev := filepath.Join(tmp, "tpmrm0")
	if err := os.WriteFile(tpmDev, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}

	efivars := filepath.Join(tmp, "efivars")
	if err := os.MkdirAll(efivars, 0o755); err != nil {
		t.Fatal(err)
	}

	systemdDir := filepath.Join(tmp, "systemd-system")
	if err := os.MkdirAll(systemdDir, 0o755); err != nil {
		t.Fatal(err)
	}

	grubDir := filepath.Join(tmp, "boot-grub")
	if err := os.MkdirAll(grubDir, 0o755); err != nil {
		t.Fatal(err)
	}

	grubDefault := filepath.Join(tmp, "default-grub")
	if err := os.WriteFile(grubDefault, []byte("GRUB_DEFAULT=0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	return &installEnvFixture{
		rootDir:       tmp,
		binDir:        binDir,
		osReleasePath: osRelease,
		tpmDevicePath: tpmDev,
		efivarsDir:    efivars,
		systemdRunDir: systemdDir,
		grubDir:       grubDir,
		grubDefault:   grubDefault,
	}
}

func (f *installEnvFixture) setStub(t *testing.T, name, body string) {
	t.Helper()
	p := filepath.Join(f.binDir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (f *installEnvFixture) run(t *testing.T) (string, error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh installer tests require a Unix environment")
	}
	script := filepath.Join(repoRoot(t), "scripts", "install.sh")
	cmd := exec.Command("sh", script)
	env := []string{
		"PATH=" + f.binDir + ":/usr/bin:/bin",
		"TREEWARD_DRY_RUN=1",
		"TREEWARD_OS_RELEASE=" + f.osReleasePath,
		"TREEWARD_TPM_DEVICE=" + f.tpmDevicePath,
		"TREEWARD_EFIVARS_DIR=" + f.efivarsDir,
		"TREEWARD_SYSTEMD_RUN_DIR=" + f.systemdRunDir,
		"TREEWARD_GRUB_DIR=" + f.grubDir,
		"TREEWARD_GRUB_DEFAULT=" + f.grubDefault,
	}
	env = append(env, f.extraEnv...)
	cmd.Env = env

	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

func TestInstallScriptPreflightAndDryRun(t *testing.T) {
	t.Run("dry-run succeeds on Ubuntu 24.04 noble with env overrides", func(t *testing.T) {
		f := newValidInstallFixture(t)
		f.extraEnv = []string{
			"TREEWARD_APT_URL=https://staging.treeward.ai/apt",
			"TREEWARD_GPG_URL=https://staging.treeward.ai/gpg.key",
		}
		out, err := f.run(t)
		if err != nil {
			t.Fatalf("expected success, got error %v:\n%s", err, out)
		}
		for _, want := range []string{
			"DRY RUN: skipping system modifications",
			"https://staging.treeward.ai/gpg.key",
			"https://staging.treeward.ai/apt noble main",
			"linux-image-shirudo shirudo-runtime treeward-agent",
			"sudo reboot",
			"treeward-agent enroll",
			"--token-stdin",
			"--pubkey-sha256",
			"--env-file /etc/treeward/agent.env",
			"sudo systemctl enable --now treeward-agent",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("expected output to contain %q, got:\n%s", want, out)
			}
		}
	})

	t.Run("dry-run succeeds on Debian 12 bookworm", func(t *testing.T) {
		f := newValidInstallFixture(t)
		if err := os.WriteFile(f.osReleasePath, []byte("ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := f.run(t)
		if err != nil {
			t.Fatalf("expected success, got error %v:\n%s", err, out)
		}
		if !strings.Contains(out, "https://get.treeward.ai/apt bookworm main") {
			t.Errorf("expected bookworm repo line, got:\n%s", out)
		}
	})

	t.Run("fails when not root", func(t *testing.T) {
		f := newValidInstallFixture(t)
		f.setStub(t, "id", "echo 1000")
		out, err := f.run(t)
		if err == nil {
			t.Fatalf("expected failure for non-root, got:\n%s", out)
		}
		if !strings.Contains(out, "must be run as root") {
			t.Errorf("unexpected error message:\n%s", out)
		}
	})

	t.Run("fails on unsupported OS", func(t *testing.T) {
		f := newValidInstallFixture(t)
		if err := os.WriteFile(f.osReleasePath, []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := f.run(t)
		if err == nil {
			t.Fatalf("expected failure for Ubuntu 22.04, got:\n%s", out)
		}
		if !strings.Contains(out, "Unsupported OS") {
			t.Errorf("unexpected error message:\n%s", out)
		}
	})

	t.Run("fails on unsupported architecture", func(t *testing.T) {
		f := newValidInstallFixture(t)
		f.setStub(t, "dpkg", "echo arm64")
		out, err := f.run(t)
		if err == nil {
			t.Fatalf("expected failure for arm64, got:\n%s", out)
		}
		if !strings.Contains(out, "Unsupported architecture: arm64") {
			t.Errorf("unexpected error message:\n%s", out)
		}
	})

	t.Run("fails when systemd is absent", func(t *testing.T) {
		f := newValidInstallFixture(t)
		if err := os.RemoveAll(f.systemdRunDir); err != nil {
			t.Fatal(err)
		}
		out, err := f.run(t)
		if err == nil {
			t.Fatalf("expected failure when systemd is absent, got:\n%s", out)
		}
		if !strings.Contains(out, "systemd") {
			t.Errorf("unexpected error message:\n%s", out)
		}
	})

	t.Run("fails when Secure Boot is enabled via mokutil", func(t *testing.T) {
		f := newValidInstallFixture(t)
		f.setStub(t, "mokutil", "echo 'SecureBoot enabled'")
		out, err := f.run(t)
		if err == nil {
			t.Fatalf("expected failure when Secure Boot is enabled, got:\n%s", out)
		}
		if !strings.Contains(out, "Secure Boot is enabled") || !strings.Contains(out, "disable Secure Boot") {
			t.Errorf("unexpected error message:\n%s", out)
		}
	})

	t.Run("fails when Secure Boot is enabled via efivars", func(t *testing.T) {
		f := newValidInstallFixture(t)
		// 4-byte EFI attribute header + 0x01 (enabled)
		sbFile := filepath.Join(f.efivarsDir, "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
		if err := os.WriteFile(sbFile, []byte{0x06, 0x00, 0x00, 0x00, 0x01}, 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := f.run(t)
		if err == nil {
			t.Fatalf("expected failure when EFI SecureBoot var is 1, got:\n%s", out)
		}
		if !strings.Contains(out, "Secure Boot is enabled") {
			t.Errorf("unexpected error message:\n%s", out)
		}
	})

	t.Run("fails when /dev/tpmrm0 is missing", func(t *testing.T) {
		f := newValidInstallFixture(t)
		if err := os.Remove(f.tpmDevicePath); err != nil {
			t.Fatal(err)
		}
		out, err := f.run(t)
		if err == nil {
			t.Fatalf("expected failure when /dev/tpmrm0 is missing, got:\n%s", out)
		}
		if !strings.Contains(out, "TPM 2.0") || !strings.Contains(out, "/dev/tpmrm0") {
			t.Errorf("unexpected error message:\n%s", out)
		}
	})
}

func TestSystemdServiceAndDebianPackagingSanity(t *testing.T) {
	root := repoRoot(t)
	pkgDir := filepath.Join(root, "packaging", "deb", "treeward-agent")

	serviceBytes, err := os.ReadFile(filepath.Join(pkgDir, "lib", "systemd", "system", "treeward-agent.service"))
	if err != nil {
		t.Fatalf("read treeward-agent.service: %v", err)
	}
	service := string(serviceBytes)
	for _, want := range []string{
		"[Unit]",
		"[Service]",
		"[Install]",
		"ConditionPathExists=/etc/treeward/agent.env",
		"EnvironmentFile=/etc/treeward/agent.env",
		"ExecStart=/usr/bin/treeward-agent",
		"Restart=on-failure",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(service, want) {
			t.Errorf("treeward-agent.service missing %q", want)
		}
	}

	controlBytes, err := os.ReadFile(filepath.Join(pkgDir, "DEBIAN", "control.tmpl"))
	if err != nil {
		t.Fatalf("read control.tmpl: %v", err)
	}
	control := string(controlBytes)
	for _, want := range []string{
		"Package: treeward-agent",
		"Version: {{VERSION}}",
		"Architecture: {{ARCH}}",
	} {
		if !strings.Contains(control, want) {
			t.Errorf("control.tmpl missing %q", want)
		}
	}

	postinstBytes, err := os.ReadFile(filepath.Join(pkgDir, "DEBIAN", "postinst"))
	if err != nil {
		t.Fatalf("read postinst: %v", err)
	}
	postinst := string(postinstBytes)
	if strings.Contains(postinst, "systemctl enable") || strings.Contains(postinst, "systemctl start") {
		t.Errorf("postinst must not enable or start treeward-agent before enrollment")
	}

	prermBytes, err := os.ReadFile(filepath.Join(pkgDir, "DEBIAN", "prerm"))
	if err != nil {
		t.Fatalf("read prerm: %v", err)
	}
	prerm := string(prermBytes)
	if !strings.Contains(prerm, "systemctl stop treeward-agent.service") {
		t.Errorf("prerm should stop treeward-agent.service on removal")
	}
}
