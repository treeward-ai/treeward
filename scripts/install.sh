#!/usr/bin/env bash
# Treeward Linux host installer (served at https://get.treeward.ai)
# Target: Ubuntu 24.04 (or Debian-family) amd64
# "One kernel install. Zero reboots for every CVE after."
set -euo pipefail

TREEWARD_RELEASE_BASE_URL="${TREEWARD_RELEASE_BASE_URL:-https://releases.treeward.ai}"
TREEWARD_VERSION="${TREEWARD_VERSION:-latest}"
WITH_KERNEL=1
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Install treeward-agent, treeward-connector, and (by default) the signed
Shirudo kernel package on Ubuntu 24.04 / Debian-family amd64 hosts.

Options:
  --version <ver>     Release version to install (default: latest)
  --base-url <url>    Release base URL (default: https://releases.treeward.ai)
  --with-kernel       Install the signed Shirudo kernel .deb and configure GRUB (default)
  --skip-kernel       Skip Shirudo kernel package and GRUB cmdline configuration
  --dry-run           Print actions without modifying the host
  -h, --help          Show this help message

Environment:
  TREEWARD_RELEASE_BASE_URL  Override release base URL
  TREEWARD_VERSION           Override release version
EOF
}

log()  { printf '[treeward-install] %s\n' "$*"; }
warn() { printf '[treeward-install] WARN: %s\n' "$*" >&2; }
die()  { printf '[treeward-install] ERROR: %s\n' "$*" >&2; exit 1; }

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || die "--version requires a value"
      TREEWARD_VERSION="$2"
      shift 2
      ;;
    --base-url)
      [[ $# -ge 2 ]] || die "--base-url requires a value"
      TREEWARD_RELEASE_BASE_URL="$2"
      shift 2
      ;;
    --with-kernel)
      WITH_KERNEL=1
      shift
      ;;
    --skip-kernel)
      WITH_KERNEL=0
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1 (use --help for usage)"
      ;;
  esac
done

TREEWARD_RELEASE_BASE_URL="${TREEWARD_RELEASE_BASE_URL%/}"

check_privileges() {
  if [[ "$(id -u)" -ne 0 ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      warn "not running as root (continuing because --dry-run is set)"
    else
      die "must be run as root (try: curl -fsSL https://get.treeward.ai | sudo bash)"
    fi
  fi
}

check_os_and_arch() {
  local arch
  if command -v dpkg >/dev/null 2>&1; then
    arch="$(dpkg --print-architecture)"
  else
    case "$(uname -m)" in
      x86_64) arch="amd64" ;;
      *)      arch="$(uname -m)" ;;
    esac
  fi

  if [[ "$arch" != "amd64" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      warn "unsupported architecture '$arch' (expected amd64; continuing in --dry-run)"
    else
      die "unsupported architecture '$arch' (only amd64 is supported)"
    fi
  fi

  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    local os_id="${ID:-unknown}"
    local os_ver="${VERSION_ID:-unknown}"
    local os_like="${ID_LIKE:-}"
    if [[ "$os_id" == "ubuntu" && "$os_ver" == "24.04" ]]; then
      log "detected supported OS: Ubuntu 24.04 ($arch)"
    elif [[ "$os_id" == "debian" || "$os_id" == "ubuntu" || "$os_like" == *debian* ]]; then
      warn "detected Debian-family OS (${os_id} ${os_ver}); officially tested on Ubuntu 24.04 amd64"
    else
      if [[ "$DRY_RUN" -eq 1 ]]; then
        warn "unsupported OS '${os_id} ${os_ver}' (expected Ubuntu 24.04 / Debian-family; continuing in --dry-run)"
      else
        die "unsupported OS '${os_id} ${os_ver}' (expected Ubuntu 24.04 or Debian-family)"
      fi
    fi
  else
    warn "/etc/os-release not found; unable to verify Linux distribution"
  fi
}

check_tpm() {
  if [[ -c /dev/tpmrm0 ]]; then
    log "TPM 2.0 resource manager detected (/dev/tpmrm0)"
  else
    warn "TPM 2.0 device (/dev/tpmrm0) not found — hardware TPM attestation will be unavailable until a TPM is attached"
  fi
}

check_secure_boot() {
  if command -v mokutil >/dev/null 2>&1; then
    local sb_state
    sb_state="$(mokutil --sb-state 2>/dev/null || true)"
    if [[ "$sb_state" == *"SecureBoot enabled"* ]]; then
      warn "Secure Boot is enabled — ensure the Shirudo kernel signing key (MOK) is enrolled before rebooting"
    elif [[ -n "$sb_state" ]]; then
      log "Secure Boot status: $sb_state"
    fi
  elif [[ -d /sys/firmware/efi/efivars ]]; then
    log "UEFI firmware detected (install mokutil to inspect Secure Boot state)"
  else
    log "BIOS/legacy boot detected (Secure Boot not applicable)"
  fi
}

sha256_verify() {
  local sums_file="$1"
  local target_file="$2"
  local base_name
  base_name="$(basename "$target_file")"

  local expected
  expected="$(awk -v f="$base_name" '$2 == f || $2 == ("*" f) { print $1; exit }' "$sums_file")"
  [[ -n "$expected" ]] || die "no SHA256SUMS entry found for $base_name"

  local actual
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$target_file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$target_file" | awk '{print $1}')"
  else
    die "neither sha256sum nor shasum is installed"
  fi

  if [[ "$actual" != "$expected" ]]; then
    die "SHA-256 mismatch for $base_name (expected $expected, got $actual)"
  fi
  log "verified SHA-256 for $base_name"
}

download_file() {
  local url="$1"
  local dest="$2"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] curl -fsSL %q -o %q\n' "$url" "$dest"
    return 0
  fi
  curl -fsSL --retry 3 --retry-delay 2 "$url" -o "$dest"
}

configure_grub_cmdline() {
  local grub_file="/etc/default/grub"
  local required_flags=(
    "lsm=bpf"
    "bpf.keyring_unsealed=1"
    "dm_verity.keyring_unsealed=1"
  )

  if [[ ! -f "$grub_file" ]]; then
    warn "$grub_file not found; skipping GRUB cmdline configuration"
    return 0
  fi

  local current_line=""
  current_line="$(grep -E '^GRUB_CMDLINE_LINUX_DEFAULT=' "$grub_file" | tail -n1 || true)"
  local current_val=""
  if [[ -n "$current_line" ]]; then
    current_val="${current_line#GRUB_CMDLINE_LINUX_DEFAULT=}"
    current_val="${current_val%\"}"
    current_val="${current_val#\"}"
  fi

  local updated_val="$current_val"
  local flag
  for flag in "${required_flags[@]}"; do
    case " $updated_val " in
      *" $flag "*) ;;
      *) updated_val="${updated_val:+$updated_val }$flag" ;;
    esac
  done

  if [[ "$updated_val" == "$current_val" && -n "$current_line" ]]; then
    log "GRUB_CMDLINE_LINUX_DEFAULT already contains required Shirudo kernel flags"
    return 0
  fi

  log "updating GRUB_CMDLINE_LINUX_DEFAULT in $grub_file"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] set GRUB_CMDLINE_LINUX_DEFAULT="%s" in %s\n' "$updated_val" "$grub_file"
    printf '[dry-run] update-grub\n'
    return 0
  fi

  local tmp_grub
  tmp_grub="$(mktemp)"
  if [[ -n "$current_line" ]]; then
    awk -v val="$updated_val" '
      /^GRUB_CMDLINE_LINUX_DEFAULT=/ && !done {
        print "GRUB_CMDLINE_LINUX_DEFAULT=\"" val "\""
        done=1
        next
      }
      { print }
    ' "$grub_file" > "$tmp_grub"
  else
    cat "$grub_file" > "$tmp_grub"
    printf 'GRUB_CMDLINE_LINUX_DEFAULT="%s"\n' "$updated_val" >> "$tmp_grub"
  fi
  chmod 0644 "$tmp_grub"
  mv "$tmp_grub" "$grub_file"

  if command -v update-grub >/dev/null 2>&1; then
    update-grub
  elif command -v grub-mkconfig >/dev/null 2>&1; then
    grub-mkconfig -o /boot/grub/grub.cfg
  else
    warn "neither update-grub nor grub-mkconfig found; regenerate GRUB config manually"
  fi
}

main() {
  check_privileges
  check_os_and_arch
  check_tpm
  check_secure_boot

  local release_dir="${TREEWARD_RELEASE_BASE_URL}/${TREEWARD_VERSION}"
  WORKDIR="$(mktemp -d)"
  trap '[[ -n "${WORKDIR:-}" ]] && rm -rf "$WORKDIR"' EXIT

  local sums_file="${WORKDIR}/SHA256SUMS"
  log "fetching checksums from ${release_dir}/SHA256SUMS"
  download_file "${release_dir}/SHA256SUMS" "$sums_file"

  local ver_tag="$TREEWARD_VERSION"
  if [[ "$DRY_RUN" -eq 0 && "$ver_tag" == "latest" ]]; then
    # Resolve concrete version from SHA256SUMS filename: treeward-agent_<ver>_amd64.deb
    ver_tag="$(awk '/treeward-agent_.*_amd64\.deb$/ {
      sub(/^.*treeward-agent_/, "", $2);
      sub(/_amd64\.deb$/, "", $2);
      print $2;
      exit
    }' "$sums_file")"
    [[ -n "$ver_tag" ]] || die "could not determine package version from SHA256SUMS"
  fi

  local packages=(
    "treeward-connector_${ver_tag}_amd64.deb"
    "treeward-agent_${ver_tag}_amd64.deb"
  )
  if [[ "$WITH_KERNEL" -eq 1 ]]; then
    packages+=("shirudo-kernel_${ver_tag}_amd64.deb")
  else
    log "skipping Shirudo kernel package (--skip-kernel)"
  fi

  local pkg
  local downloaded=()
  for pkg in "${packages[@]}"; do
    local dest="${WORKDIR}/${pkg}"
    log "downloading ${pkg}"
    download_file "${release_dir}/${pkg}" "$dest"
    if [[ "$DRY_RUN" -eq 0 ]]; then
      sha256_verify "$sums_file" "$dest"
    else
      printf '[dry-run] verify SHA-256 for %s against %s\n' "$pkg" "$sums_file"
    fi
    downloaded+=("$dest")
  done

  log "installing packages"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] dpkg -i %s\n' "${downloaded[*]}"
  else
    if ! dpkg -i "${downloaded[@]}"; then
      log "resolving package dependencies via apt-get"
      apt-get update -qq
      apt-get install -f -y
    fi
  fi

  if [[ "$WITH_KERNEL" -eq 1 ]]; then
    configure_grub_cmdline
  fi

  if command -v systemctl >/dev/null 2>&1; then
    run_cmd systemctl daemon-reload
  fi

  cat <<'EOF'

Treeward packages installed successfully.
One kernel install. Zero reboots for every CVE after.

Next steps:
EOF
  if [[ "$WITH_KERNEL" -eq 1 ]]; then
    cat <<'EOF'
  1. Reboot into the Shirudo kernel:
       sudo reboot
  2. Enroll this host into your Treeward fleet:
       sudo treeward-enroll --token <fleet-token>
EOF
  else
    cat <<'EOF'
  1. Enroll this host into your Treeward fleet:
       sudo treeward-enroll --token <fleet-token>
EOF
  fi
}

main "$@"
