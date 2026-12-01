# Existing Linux Hosts Onboarding (Ubuntu 24.04 amd64)

> **One kernel install. Zero reboots for every CVE after.**

This guide covers onboarding existing Ubuntu 24.04 (and Debian-family) `amd64` hosts to Treeward with `treeward-connector`, `treeward-agent`, and the signed Shirudo kernel package.

## User Quickstart (3 Commands)

1. **Install Treeward packages and the Shirudo kernel:**

   ```bash
   curl -fsSL https://get.treeward.ai | sudo bash
   ```

   What `install.sh` does:
   - Verifies Ubuntu 24.04 (or Debian-family) `amd64`, root privileges, TPM 2.0 (`/dev/tpmrm0`, warns if absent), and Secure Boot status.
   - Downloads and verifies `SHA256SUMS` for `treeward-connector`, `treeward-agent` (which includes `/usr/local/bin/treeward-enroll`), and `shirudo-kernel`.
   - Safely appends `lsm=bpf bpf.keyring_unsealed=1 dm_verity.keyring_unsealed=1` to `GRUB_CMDLINE_LINUX_DEFAULT` in `/etc/default/grub` without duplicating existing flags and runs `update-grub`.
   - Reloads systemd units.

2. **Reboot once into the Shirudo kernel:**

   ```bash
   sudo reboot
   ```

3. **Enroll the host into your Treeward fleet:**

   ```bash
   sudo treeward-enroll --token <fleet-token>
   ```

   `treeward-enroll` writes `/etc/treeward/agent.env` (mode `0600`), enables and restarts `treeward-connector` and `treeward-agent`, and verifies `http://127.0.0.1:8090/healthz`.

### Common Installer & Enrollment Flags

- **Dry-run without modifying the host:**
  ```bash
  curl -fsSL https://get.treeward.ai | bash -s -- --dry-run
  ```
- **Skip kernel installation** (e.g., Shirudo kernel already installed or testing with stub runtime):
  ```bash
  curl -fsSL https://get.treeward.ai | sudo bash -s -- --skip-kernel
  ```
- **Pin a specific release version or mirror:**
  ```bash
  curl -fsSL https://get.treeward.ai | sudo bash -s -- \
    --version v0.1.0 \
    --base-url https://releases.treeward.ai
  ```
- **Custom control plane, node name, rollout ring, and labels:**
  ```bash
  sudo treeward-enroll \
    --token <fleet-token> \
    --control-plane https://api.treeward.ai \
    --node-name prod-web-01 \
    --rollout canary \
    --labels env=prod,region=us-east-1
  ```

---

## Maintainer Guide

### Building `.deb` Packages Locally

```bash
./packaging/deb/build-deb.sh 0.1.0
```

Outputs in `dist/`:
- `treeward-agent_0.1.0_amd64.deb` (includes `/usr/bin/treeward-agent`, `/usr/local/bin/treeward-enroll`, and `treeward-agent.service`)
- `treeward-connector_0.1.0_amd64.deb` (includes `/usr/bin/treeward-connector` and `treeward-connector.service`)
- `SHA256SUMS`

`build-deb.sh` uses `dpkg-deb --build --root-owner-group` when available and falls back to portable `tar` + `ar` on hosts without `dpkg-deb`.

### Cutting a Release

Push a `v*` tag (e.g., `git tag v0.1.0 && git push origin v0.1.0`) or run the **Release Linux Packages** workflow (`.github/workflows/release-packages.yml`) manually via `workflow_dispatch`.

The workflow builds the `amd64` `.deb` packages, bundles `install.sh` and `treeward-enroll.sh`, computes `SHA256SUMS`, uploads workflow artifacts, attaches assets to the GitHub Release, and (when R2 secrets are configured) syncs to Cloudflare R2 under `v<version>/` and `latest/`.

### Hosting `get.treeward.ai` and `releases.treeward.ai` on Cloudflare R2 + Worker

1. **R2 bucket (`releases.treeward.ai`):**
   - Create an R2 bucket (e.g. `treeward-releases`) and attach the custom domain `releases.treeward.ai`.
   - Configure repository secrets in GitHub Actions:
     - `R2_BUCKET`
     - `R2_ENDPOINT` (e.g. `https://<account-id>.r2.cloudflarestorage.com`)
     - `R2_ACCESS_KEY_ID`
     - `R2_SECRET_ACCESS_KEY`
   - Publish the signed `shirudo-kernel_<ver>_amd64.deb` alongside the Treeward `.deb` packages and update `SHA256SUMS` in `v<ver>/` and `latest/`.
2. **Installer entrypoint (`get.treeward.ai`):**
   - Deploy a lightweight Cloudflare Worker on `get.treeward.ai/*` that proxies `GET /` to `https://releases.treeward.ai/latest/install.sh` with `Content-Type: text/x-shellscript; charset=utf-8` and short cache TTL (`Cache-Control: public, max-age=300`).
