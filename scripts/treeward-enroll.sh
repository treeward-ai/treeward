#!/usr/bin/env bash
# Treeward Linux host enrollment helper (installed at /usr/local/bin/treeward-enroll)
set -euo pipefail

CONTROL_PLANE="${TREEWARD_API_URL:-https://api.treeward.ai}"
ENROLL_TOKEN="${TREEWARD_ENROLL_TOKEN:-}"
NODE_NAME=""
ROLLOUT="${TREEWARD_ROLLOUT:-canary}"
LABELS="${TREEWARD_LABELS:-}"
RUNTIME="${TREEWARD_RUNTIME:-shirudo}"
TREE_PUBKEY="${TREEWARD_TREE_PUBKEY:-}"
TREE_PUBKEY_SHA256="${TREEWARD_TREE_PUBKEY_SHA256:-}"
CONNECTOR_ADDR="${TREEWARD_CONNECTOR_ADDR:-127.0.0.1:8090}"
ENV_FILE="${TREEWARD_ENV_FILE:-/etc/treeward/agent.env}"
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: treeward-enroll --token <fleet-token> [OPTIONS]

Configure /etc/treeward/agent.env (mode 0600), enable and restart
treeward-connector and treeward-agent, and verify local health.

Options:
  --token <token>             Fleet enrollment token (required; or TREEWARD_ENROLL_TOKEN)
  --control-plane <url>       Control-plane API URL (default: https://api.treeward.ai)
  --node-name <name>          Node name reported to control plane (default: hostname -s)
  --rollout <ring>            Rollout ring label (default: canary)
  --labels <k=v,k2=v2>        Extra comma-separated node labels
  --runtime <shirudo|stub>    Agent runtime backend (default: shirudo)
  --tree-pubkey <hex>         Pinned Ed25519 tree public key (hex)
  --tree-pubkey-sha256 <hex>  Pinned SHA-256 fingerprint of tree public key
  --env-file <path>           Path to environment file (default: /etc/treeward/agent.env)
  --dry-run                   Print actions without modifying the host
  -h, --help                  Show this help message
EOF
}

log()  { printf '[treeward-enroll] %s\n' "$*"; }
warn() { printf '[treeward-enroll] WARN: %s\n' "$*" >&2; }
die()  { printf '[treeward-enroll] ERROR: %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --token)
      [[ $# -ge 2 ]] || die "--token requires a value"
      ENROLL_TOKEN="$2"
      shift 2
      ;;
    --control-plane)
      [[ $# -ge 2 ]] || die "--control-plane requires a value"
      CONTROL_PLANE="$2"
      shift 2
      ;;
    --node-name)
      [[ $# -ge 2 ]] || die "--node-name requires a value"
      NODE_NAME="$2"
      shift 2
      ;;
    --rollout)
      [[ $# -ge 2 ]] || die "--rollout requires a value"
      ROLLOUT="$2"
      shift 2
      ;;
    --labels)
      [[ $# -ge 2 ]] || die "--labels requires a value"
      LABELS="$2"
      shift 2
      ;;
    --runtime)
      [[ $# -ge 2 ]] || die "--runtime requires a value"
      RUNTIME="$2"
      shift 2
      ;;
    --tree-pubkey)
      [[ $# -ge 2 ]] || die "--tree-pubkey requires a value"
      TREE_PUBKEY="$2"
      shift 2
      ;;
    --tree-pubkey-sha256)
      [[ $# -ge 2 ]] || die "--tree-pubkey-sha256 requires a value"
      TREE_PUBKEY_SHA256="$2"
      shift 2
      ;;
    --env-file)
      [[ $# -ge 2 ]] || die "--env-file requires a value"
      ENV_FILE="$2"
      shift 2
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

if [[ -z "$ENROLL_TOKEN" ]]; then
  die "--token is required (or set TREEWARD_ENROLL_TOKEN)"
fi

if [[ -z "$NODE_NAME" ]]; then
  NODE_NAME="$(hostname -s 2>/dev/null || hostname)"
fi

CONTROL_PLANE="${CONTROL_PLANE%/}"

if [[ "$(id -u)" -ne 0 && "$DRY_RUN" -eq 0 ]]; then
  die "must be run as root (try: sudo treeward-enroll --token <fleet-token>)"
fi

generate_local_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  elif [[ -r /dev/urandom ]]; then
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
  else
    die "cannot generate TREEWARD_LOCAL_TOKEN (need openssl or /dev/urandom)"
  fi
}

LOCAL_TOKEN="${TREEWARD_LOCAL_TOKEN:-}"
if [[ -z "$LOCAL_TOKEN" && -r "$ENV_FILE" ]]; then
  LOCAL_TOKEN="$(awk -F= '/^TREEWARD_LOCAL_TOKEN=/ { print substr($0, index($0, "=") + 1); exit }' "$ENV_FILE" || true)"
fi
if [[ -z "$LOCAL_TOKEN" ]]; then
  LOCAL_TOKEN="$(generate_local_token)"
fi

CONNECTOR_URL="http://${CONNECTOR_ADDR}"

render_env() {
  cat <<EOF
# Managed by treeward-enroll
TREEWARD_API_URL=${CONTROL_PLANE}
TREEWARD_ENROLL_TOKEN=${ENROLL_TOKEN}
TREEWARD_CLUSTER=${NODE_NAME}
TREEWARD_CONNECTOR_ADDR=${CONNECTOR_ADDR}
TREEWARD_CONNECTOR_URL=${CONNECTOR_URL}
TREEWARD_LOCAL_AUTH=token
TREEWARD_LOCAL_TOKEN=${LOCAL_TOKEN}
TREEWARD_CREDENTIAL_FILE=/var/lib/treeward-connector/credentials.json
TREEWARD_RUNTIME=${RUNTIME}
NODE_NAME=${NODE_NAME}
TREEWARD_ROLLOUT=${ROLLOUT}
EOF
  if [[ -n "$LABELS" ]]; then
    printf 'TREEWARD_LABELS=%s\n' "$LABELS"
  fi
  if [[ -n "$TREE_PUBKEY" ]]; then
    printf 'TREEWARD_TREE_PUBKEY=%s\n' "$TREE_PUBKEY"
  fi
  if [[ -n "$TREE_PUBKEY_SHA256" ]]; then
    printf 'TREEWARD_TREE_PUBKEY_SHA256=%s\n' "$TREE_PUBKEY_SHA256"
  fi
}

if [[ "$DRY_RUN" -eq 1 ]]; then
  log "dry-run: would write ${ENV_FILE} (mode 0600):"
  render_env | sed 's/TREEWARD_ENROLL_TOKEN=.*/TREEWARD_ENROLL_TOKEN=<redacted>/; s/TREEWARD_LOCAL_TOKEN=.*/TREEWARD_LOCAL_TOKEN=<redacted>/'
  log "dry-run: would enable and restart treeward-connector and treeward-agent"
  log "dry-run: would verify ${CONNECTOR_URL}/healthz"
  exit 0
fi

install -d -m 0750 "$(dirname "$ENV_FILE")"
install -d -m 0750 /var/lib/treeward-connector /var/lib/treeward-agent

tmp_env="$(mktemp)"
trap 'rm -f "$tmp_env"' EXIT
umask 0077
render_env > "$tmp_env"
chmod 0600 "$tmp_env"
mv "$tmp_env" "$ENV_FILE"
log "wrote ${ENV_FILE} (mode 0600)"

if ! command -v systemctl >/dev/null 2>&1; then
  warn "systemctl not found; start treeward-connector and treeward-agent manually"
  exit 0
fi

systemctl daemon-reload
systemctl enable treeward-connector treeward-agent >/dev/null
systemctl restart treeward-connector
systemctl restart treeward-agent

health_url="${CONNECTOR_URL}/healthz"
log "verifying connector health at ${health_url}"
healthy=0
for _ in $(seq 1 15); do
  if curl -fsS --max-time 2 "$health_url" >/dev/null 2>&1; then
    healthy=1
    break
  fi
  sleep 1
done

conn_state="$(systemctl is-active treeward-connector 2>/dev/null || true)"
agent_state="$(systemctl is-active treeward-agent 2>/dev/null || true)"

printf '\nTreeward enrollment status:\n'
printf '  node:               %s\n' "$NODE_NAME"
printf '  control-plane:      %s\n' "$CONTROL_PLANE"
printf '  rollout:            %s\n' "$ROLLOUT"
printf '  treeward-connector: %s\n' "${conn_state:-unknown}"
printf '  treeward-agent:     %s\n' "${agent_state:-unknown}"
if [[ "$healthy" -eq 1 ]]; then
  printf '  healthz:            ok (%s)\n' "$health_url"
else
  warn "connector did not respond on ${health_url} within 15s (check: journalctl -u treeward-connector -n 50)"
  exit 1
fi
