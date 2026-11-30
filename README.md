# Treeward

Fleet control plane for [Shirudo](https://docs.shirudo.dev/) — ward of the upatch tree.

Approve → sign → canary → promote → revert. Shirudo loads BPF on the box; Treeward wards the tree across the fleet.

## Quickstart

Run the full control-plane demo locally in a single command.

> **Note:** The quickstart uses **stub agents** (three simulated in-memory nodes with fixture attestation quotes and **no eBPF or kernel enforcement**). For real kernel upatch enforcement with Shirudo, see [Shirudo runtime (advanced)](#shirudo-runtime-advanced) below.

### Prerequisites

- [Docker](https://docs.docker.com/get-docker/) (daemon running)
- [kind](https://kind.sigs.k8s.io/docs/user/quick-start/#installation)
- [kubectl](https://kubernetes.io/docs/tasks/tools/)
- `curl`

*(No local Go toolchain is required on Linux — `./bin/treeward` is extracted directly from the `treeward:quickstart` container image. On non-Linux hosts such as macOS, [Go](https://go.dev/dl/) 1.26+ is used as a fallback to build `./bin/treeward`.)*

### Run it

```bash
make quickstart
```

`make quickstart` is idempotent and handles everything from a clean checkout:

1. Checks prerequisites and Docker availability.
2. Generates distinct random `TREEWARD_ENROLL_TOKEN`, `TREEWARD_ADMIN_BOOTSTRAP_TOKEN`, and `TREEWARD_LOCAL_TOKEN` secrets into `.treeward/quickstart.env` (mode `0600`, gitignored) on first run, reusing them on subsequent runs (or honoring explicit env overrides).
3. Creates a dedicated Kind cluster named `treeward-quickstart` (skips creation if it already exists).
4. Builds the `treeward:quickstart` image, loads it into Kind, and extracts `./bin/treeward` from the image (falling back to `go build` on non-Linux hosts).
5. Applies Kubernetes Secrets and `deploy/k8s/treeward.yaml` (automatically restarting workloads if secrets changed on an existing cluster), then waits for `treeward-api`, `treeward-connector`, and `treeward-agent` rollouts.
6. Port-forwards `svc/treeward-api` to `127.0.0.1:8080` in the background (tracked via `.treeward/port-forward.pid`).
7. Mints distinct operator (`TREEWARD_TOKEN`, role `admin`) and approver (`TREEWARD_APPROVER_TOKEN`, role `approver`) bearer tokens via `POST /v1/tokens` and saves them to `.treeward/quickstart.env`.
8. Runs the end-to-end demo (`scripts/demo.sh`) with pass/fail output per step.

### What the demo shows

`make demo` (run automatically at the end of `make quickstart`) authenticates with `TREEWARD_TOKEN` (and `TREEWARD_APPROVER_TOKEN` for the approval step) and verifies the full control-plane lifecycle against the stub fleet:

- **Health & inventory:** confirms the API is reachable and 3 stub nodes (`*-canary`, `*-n1`, `*-n2`) are reporting through the connector.
- **Artifact & binding:** registers a demo artifact (SHA-256 digest) and creates a `draft` binding (recording `createdBy` from the operator token).
- **Approve:** approves the binding using the distinct approver token (enforcing two-person separation of duties; audit actor derived from the authenticated token).
- **Canary:** rolls out to the `treeward.ai/rollout=canary` node only and verifies non-canary nodes remain untouched.
- **Promote:** promotes the binding fleet-wide and verifies all nodes load the digest.
- **Attest:** runs an attestation campaign and verifies stub quotes pass on all nodes.
- **Revert:** reverts the binding and verifies all nodes unload the digest.
- **Audit:** verifies `approve`, `canary`, `promote`, `attest.start`, and `revert` are recorded in the audit log.

To use the CLI interactively after `make quickstart`:

```bash
set -a; source .treeward/quickstart.env; set +a
./bin/treeward nodes
./bin/treeward bindings
./bin/treeward audit
```

### Teardown

```bash
make teardown
```

Stops the background port-forward, deletes the `treeward-quickstart` Kind cluster (without touching any other Kind cluster), and removes `.treeward/`. To preserve `.treeward/quickstart.env` across rebuilds:

```bash
./scripts/teardown.sh --keep-state
```

### Troubleshooting

- **Port `8080` already in use:** Quickstart refuses to clobber another process bound to `127.0.0.1:8080`. Choose an alternate local port:
  ```bash
  TREEWARD_API_PORT=18080 make quickstart
  ```
- **Docker daemon not reachable:** Start Docker Desktop or the `dockerd` service and verify `docker info` succeeds.
- **Pods fail to start or stay Pending:** Inspect cluster state and logs:
  ```bash
  make status
  make logs
  ```
- **401 Unauthorized after changing secrets:** Re-run `make quickstart` with the new `TREEWARD_ENROLL_TOKEN` / `TREEWARD_ADMIN_BOOTSTRAP_TOKEN` / `TREEWARD_LOCAL_TOKEN`; quickstart detects the secret change, restarts the workloads automatically, and mints a fresh operator token.

## Pause on hard fail

After canary, a **hard failure** sets the binding to `paused` (no auto-revert; human chooses revert or continue later). Promote is rejected while paused.

| Trigger | How to demo |
|---------|-------------|
| Attest verify fail on a canary-labeled node | Agent env `TREEWARD_ATTEST_FAIL=<node-id>` (e.g. `treeward-quickstart-control-plane-canary`), then `treeward canary …` + `treeward attest` |
| Upatch load error on canary set | Agent env `TREEWARD_LOAD_FAIL=1`, then canary a binding — stub agent reports `load error: <digest>` |

## Layout

```
cmd/api|connector|agent|treeward
internal/{api,runtime,signer,store,types}
deploy/k8s/treeward.yaml
scripts/{quickstart,demo,teardown}.sh
```

## Shirudo runtime (advanced)

Quickstart runs with `TREEWARD_RUNTIME=stub` (no kernel enforcement). Running with real eBPF upatch enforcement via [Shirudo](https://docs.shirudo.dev/) is a separate, advanced setup on Linux hosts/VMs with `shirudo-runtime` installed and `TREEWARD_RUNTIME=shirudo`:

- **Direct VM / host enrollment (`treeward-agent enroll`):** On standalone Linux VMs or bare-metal hosts (where running a separate cluster `treeward-connector` is unnecessary), `treeward-agent` can enroll directly with a Treeward control plane (`treeward-cp` or `treeward-api`), verify the tenant signing key against its SHA-256 fingerprint, persist rotated credentials (`0600`), and render `/etc/treeward/agent.env`:
  ```bash
  printf '%s\n' "$ENROLL_TOKEN" | sudo treeward-agent enroll \
    --api https://api.treeward.ai \
    --token-stdin \
    --pubkey-sha256 "$TENANT_PUBKEY_SHA256" \
    --env-file /etc/treeward/agent.env
  sudo systemctl enable --now treeward-agent
  ```
  Kubernetes clusters continue to use `treeward-connector` (`TREEWARD_LOCAL_AUTH=k8s`) with the `treeward-agent` DaemonSet (`TREEWARD_TREE_PUBKEY` or `TREEWARD_TREE_PUBKEY_SHA256`).
- **Signed tree verification (default ON for `shirudo`):** When running with `--runtime=shirudo` (or `TREEWARD_RUNTIME=shirudo`), signed tree-op verification is enabled by default and fails closed if neither `TREEWARD_TREE_PUBKEY` nor `TREEWARD_TREE_PUBKEY_SHA256` (or a verified key in `TREEWARD_CREDENTIAL_FILE`) is configured. Obtain the control plane's public key or SHA-256 fingerprint from the Treeward console / `GET /v1/desired` (`treePubKey` field) and pin it out-of-band (set `TREEWARD_VERIFY_TREE=0` only to explicitly disable verification, which logs a warning).
- **Signed unload directives:** Operators build a signed UNLOAD directive alongside each upatch artifact using the convention `<SHIRUDO_UPATCH_DIR>/<name>.unload.upatch`. Treeward never holds the operator signing key; on revert, the agent invokes `shirudo-runtime upatch unload <SHIRUDO_UPATCH_DIR>/<name>.unload.upatch`. If the directive file is missing, the agent logs an error and skips the unload call.
- **Ownership tracking:** The agent persists the set of upatches that have appeared in a Treeward desired state in `<SHIRUDO_STATE_DIR>/owned.json` (default `/var/lib/treeward-agent/owned.json`). Externally loaded upatches not present in `owned.json` (such as `app-sandbox`) are never unloaded by Treeward.

## Security & configuration

See [`SECURITY_MODEL.md`](SECURITY_MODEL.md) for the threat model, signed tree chain verification, and attestation trust boundaries.

- **Split bootstrap & local tokens:** `api` requires distinct `TREEWARD_ENROLL_TOKEN` (connector enrollment) and `TREEWARD_ADMIN_BOOTSTRAP_TOKEN` (operator token minting). `connector` protects `/v1/local/*` with `TREEWARD_LOCAL_TOKEN` (shared-token mode for non-Kubernetes VMs) or `TREEWARD_LOCAL_AUTH=k8s` (Kubernetes projected ServiceAccount tokens validated via `TokenReview` and bound to the pod's `spec.nodeName`, rejecting cross-node spoofing with `403 Forbidden`); it fails closed if neither is configured (`TREEWARD_LOCAL_AUTH=off` is permitted only on loopback addresses for local dev).
- **Fail-closed attestation:** When `SHIRUDO_BIN` is unset on `api`, unverified attestation quotes fail closed (recorded as `pass: false, verified: false`). Set `TREEWARD_ALLOW_STUB_ATTEST=true` only for stub-agent dev/demo setups (logs a startup warning).
- **RBAC & two-person approval:** Operator tokens support `--role <viewer|operator|approver|admin>` (default `admin` if omitted):
  ```bash
  ./bin/treeward token create alice --role operator
  ./bin/treeward token create bob --role approver
  ./bin/treeward token create audit-ro --role viewer
  ./bin/treeward token list
  ```
  Actor identities on bindings and audit events are bound to the authenticated token. By default, the principal who created a binding cannot approve it (`403 Forbidden`), and already-approved bindings cannot be re-approved (`409 Conflict`); set `TREEWARD_ALLOW_SELF_APPROVE=true` on `api` only for single-operator dev/demo setups.
- **TLS 1.3:** Set both `TREEWARD_TLS_CERT` and `TREEWARD_TLS_KEY` on `api` or `connector` to serve HTTPS with TLS 1.3 minimum (e.g. from a mounted Kubernetes TLS Secret). Automated in-cluster TLS / custom CA provisioning for agent-to-connector traffic is tracked as a follow-up.
