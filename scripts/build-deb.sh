#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PKG_SRC="${REPO_ROOT}/packaging/deb/treeward-agent"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/dist}"
ARCH="${ARCH:-amd64}"

if [ -n "${1:-}" ]; then
    VERSION="$1"
elif [ -n "${VERSION:-}" ]; then
    VERSION="$VERSION"
else
    raw_ver="$(git -C "$REPO_ROOT" describe --tags --always --dirty 2>/dev/null || echo "0.0.0-dev")"
    VERSION="${raw_ver#v}"
    # Debian versions must start with a digit.
    if [[ ! "$VERSION" =~ ^[0-9] ]]; then
        VERSION="0.0.0+${VERSION}"
    fi
fi
VERSION="${VERSION#v}"

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "ERROR: dpkg-deb is required to build Debian packages." >&2
    exit 1
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

PKG_ROOT="${STAGE_DIR}/treeward-agent_${VERSION}_${ARCH}"
mkdir -p \
    "${PKG_ROOT}/DEBIAN" \
    "${PKG_ROOT}/usr/bin" \
    "${PKG_ROOT}/lib/systemd/system"

echo "Building treeward-agent (linux/${ARCH}, version ${VERSION})..."
CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" \
    go build -C "$REPO_ROOT" -trimpath -ldflags="-s -w" \
    -o "${PKG_ROOT}/usr/bin/treeward-agent" ./cmd/agent
chmod 0755 "${PKG_ROOT}/usr/bin/treeward-agent"

install -m 0644 \
    "${PKG_SRC}/lib/systemd/system/treeward-agent.service" \
    "${PKG_ROOT}/lib/systemd/system/treeward-agent.service"

sed \
    -e "s/{{VERSION}}/${VERSION}/g" \
    -e "s/{{ARCH}}/${ARCH}/g" \
    "${PKG_SRC}/DEBIAN/control.tmpl" > "${PKG_ROOT}/DEBIAN/control"
chmod 0644 "${PKG_ROOT}/DEBIAN/control"

install -m 0755 "${PKG_SRC}/DEBIAN/postinst" "${PKG_ROOT}/DEBIAN/postinst"
install -m 0755 "${PKG_SRC}/DEBIAN/prerm" "${PKG_ROOT}/DEBIAN/prerm"

mkdir -p "$OUT_DIR"
DEB_PATH="${OUT_DIR}/treeward-agent_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$PKG_ROOT" "$DEB_PATH"

echo "Built ${DEB_PATH}"
