#!/usr/bin/env bash
# Build treeward-agent_<ver>_amd64.deb and treeward-connector_<ver>_amd64.deb
# Uses dpkg-deb when available, or falls back to standard ar + tar.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${1:-${TREEWARD_VERSION:-0.1.0}}"
VERSION="${VERSION#v}"
ARCH="${TREEWARD_ARCH:-amd64}"
OUT_DIR="${OUT_DIR:-${ROOT_DIR}/dist}"
BIN_DIR="${BIN_DIR:-${ROOT_DIR}/bin/linux-${ARCH}}"
MAINTAINER="${TREEWARD_MAINTAINER:-Treeward Maintainers <security@treeward.ai>}"

log() { printf '[build-deb] %s\n' "$*"; }
die() { printf '[build-deb] ERROR: %s\n' "$*" >&2; exit 1; }

build_binaries_if_missing() {
  mkdir -p "$BIN_DIR"
  if [[ ! -x "${BIN_DIR}/treeward-agent" ]]; then
    log "building treeward-agent (linux/${ARCH})"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags="-s -w" \
      -o "${BIN_DIR}/treeward-agent" "${ROOT_DIR}/cmd/agent"
  fi
  if [[ ! -x "${BIN_DIR}/treeward-connector" ]]; then
    log "building treeward-connector (linux/${ARCH})"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags="-s -w" \
      -o "${BIN_DIR}/treeward-connector" "${ROOT_DIR}/cmd/connector"
  fi
}

pack_deb() {
  local stage_dir="$1"
  local out_deb="$2"

  mkdir -p "$(dirname "$out_deb")"
  rm -f "$out_deb"

  if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb --build --root-owner-group "$stage_dir" "$out_deb" >/dev/null
    return 0
  fi

  # Portable fallback using tar + ar (works on macOS and minimal Linux images).
  local tmp_ar
  tmp_ar="$(mktemp -d)"
  printf '2.0\n' > "${tmp_ar}/debian-binary"

  (cd "${stage_dir}/DEBIAN" && tar -czf "${tmp_ar}/control.tar.gz" .)
  (cd "$stage_dir" && tar --exclude='./DEBIAN' -czf "${tmp_ar}/data.tar.gz" .)

  (cd "$tmp_ar" && ar rcs "$out_deb" debian-binary control.tar.gz data.tar.gz >/dev/null 2>&1)
  rm -rf "$tmp_ar"
}

write_postinst() {
  local service_name="$1"
  local dest="$2"
  cat > "$dest" <<EOF
#!/bin/sh
set -e
mkdir -p /etc/treeward /var/lib/${service_name}
chmod 0750 /etc/treeward /var/lib/${service_name}
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
EOF
  chmod 0755 "$dest"
}

write_prerm() {
  local service_name="$1"
  local dest="$2"
  cat > "$dest" <<EOF
#!/bin/sh
set -e
if [ "\$1" = "remove" ] || [ "\$1" = "purge" ]; then
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop ${service_name}.service >/dev/null 2>&1 || true
    systemctl disable ${service_name}.service >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF
  chmod 0755 "$dest"
}

build_agent_deb() {
  local stage
  stage="$(mktemp -d)"
  trap 'rm -rf "$stage"' RETURN

  install -d -m 0755 \
    "${stage}/DEBIAN" \
    "${stage}/usr/bin" \
    "${stage}/usr/local/bin" \
    "${stage}/lib/systemd/system" \
    "${stage}/etc/treeward"

  install -m 0755 "${BIN_DIR}/treeward-agent" "${stage}/usr/bin/treeward-agent"
  install -m 0755 "${ROOT_DIR}/scripts/treeward-enroll.sh" "${stage}/usr/local/bin/treeward-enroll"
  install -m 0644 "${ROOT_DIR}/packaging/deb/systemd/treeward-agent.service" \
    "${stage}/lib/systemd/system/treeward-agent.service"

  local installed_kb
  installed_kb="$(du -sk "$stage" | awk '{print $1}')"

  cat > "${stage}/DEBIAN/control" <<EOF
Package: treeward-agent
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${installed_kb}
Maintainer: ${MAINTAINER}
Homepage: https://treeward.ai
Description: Treeward node agent for Shirudo live upatch enforcement
 Polls desired state from treeward-connector, verifies the Ed25519 hash-chained
 upatch tree, enforces BPF upatches via Shirudo, and submits TPM attestation.
 Also provides the treeward-enroll host onboarding helper.
EOF

  write_postinst "treeward-agent" "${stage}/DEBIAN/postinst"
  write_prerm "treeward-agent" "${stage}/DEBIAN/prerm"

  local out_deb="${OUT_DIR}/treeward-agent_${VERSION}_${ARCH}.deb"
  pack_deb "$stage" "$out_deb"
  log "built ${out_deb}"
}

build_connector_deb() {
  local stage
  stage="$(mktemp -d)"
  trap 'rm -rf "$stage"' RETURN

  install -d -m 0755 \
    "${stage}/DEBIAN" \
    "${stage}/usr/bin" \
    "${stage}/lib/systemd/system" \
    "${stage}/etc/treeward"

  install -m 0755 "${BIN_DIR}/treeward-connector" "${stage}/usr/bin/treeward-connector"
  install -m 0644 "${ROOT_DIR}/packaging/deb/systemd/treeward-connector.service" \
    "${stage}/lib/systemd/system/treeward-connector.service"

  local installed_kb
  installed_kb="$(du -sk "$stage" | awk '{print $1}')"

  cat > "${stage}/DEBIAN/control" <<EOF
Package: treeward-connector
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${installed_kb}
Maintainer: ${MAINTAINER}
Homepage: https://treeward.ai
Description: Treeward fleet connector daemon
 Bridges local treeward-agent nodes to the Treeward control-plane API,
 handling fleet enrollment, token rotation, inventory sync, and attestation.
EOF

  write_postinst "treeward-connector" "${stage}/DEBIAN/postinst"
  write_prerm "treeward-connector" "${stage}/DEBIAN/prerm"

  local out_deb="${OUT_DIR}/treeward-connector_${VERSION}_${ARCH}.deb"
  pack_deb "$stage" "$out_deb"
  log "built ${out_deb}"
}

generate_checksums() {
  local sums_file="${OUT_DIR}/SHA256SUMS"
  (
    cd "$OUT_DIR"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum ./*.deb | sed 's| \./| |' > "$sums_file"
    elif command -v shasum >/dev/null 2>&1; then
      shasum -a 256 ./*.deb | sed 's| \./| |' > "$sums_file"
    else
      die "neither sha256sum nor shasum found"
    fi
  )
  log "wrote ${sums_file}"
}

main() {
  mkdir -p "$OUT_DIR"
  build_binaries_if_missing
  build_agent_deb
  build_connector_deb
  generate_checksums
}

main "$@"
