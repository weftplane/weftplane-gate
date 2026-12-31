# weftplane-gate

[![CI](https://github.com/weftplane/weftplane-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/weftplane/weftplane-gate/actions/workflows/ci.yml)
[![Release](https://github.com/weftplane/weftplane-gate/actions/workflows/release.yml/badge.svg)](https://github.com/weftplane/weftplane-gate/actions/workflows/release.yml)
[![License](https://img.shields.io/github/license/weftplane/weftplane-gate)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](go.mod)

The policy decision point of the [Weftplane](https://github.com/weftplane/weftplane)
platform: fail-closed admission for `agents.weftplane.io` resources, Gate-local
signature verification, CEL policy packs and baseline invariants, the approval
workflow, runtime-policy compilation, and a hash-chained, externally anchored
decision/audit chain with explicit retention.

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform.

## What it does

- **Admission** (`POST /admission`) — validating webhook for
  `agents.weftplane.io` (`agentreleases`, `agentdefinitions`, `mcpartifacts`;
  `failurePolicy: Fail`). Denies fail-closed on unavailable inputs or
  audit-write failure, honors `request.dryRun`, bounds input resolution with a
  shared 8 s budget, and short-circuits Gate's own condition/annotation writes.
  The chart wires a dedicated webhook HTTPS listener with an in-chart CA/leaf
  and pins its CA as the VWC `caBundle` (no external cert hook needed).
  `gate.enforced=false` (env `GATE_ENFORCED`) switches to advisory Gate-lite
  mode: verdicts record `would_decision` but always allow, with a security
  warning; standalone installs only.
- **Gate-local signature verification** (`internal/verify`) — cosign bundle
  v0.3 via referrer tags, DSSE, RFC 9162 inclusion proofs + Rekor checkpoints,
  bundled roots, digest re-hashing, config media-type check, and SAN identity
  allowlist. Registry `cosign_status` is evidence only. Offline/air-gapped
  verification uses bundled key paths and bundle inclusion proofs without
  network Rekor access.
- **CEL policy engine** (`internal/policy`) — versioned built-in set
  (`gate.weftplane.io/v1`), non-disableable baseline invariants, hard/audit
  packs, combinator precedence `deny > require-approval > allow >
  default-deny`, 100 ms per-rule timeout, 4 KiB / cost-budgeted expressions,
  rule `severity` validation (`info`/`low`/`medium`/`high`/`critical`, default
  `medium`), and audit-mode `would_decision`. `type: rego` is rejected
  explicitly — Rego bundles are deferred per design-gate §11.
- **Eval and audit surfaces** — `POST /v1/eval` advisory eval API
  (`publish`, `promotion`, `deploy-precheck`, `fleet-preflight`),
  `GET /v1/audit/tail`, `GET /v1/audit/verify`, `GET /v1/audit/anchors`
  (anchors verified on read), and the `GateService` / `ApprovalService` /
  `RuntimePolicyService` ConnectRPC surfaces. Decisions are write-ahead,
  hash-chained records with canonical-JSON evidence.
- **Approval workflow** (`internal/approval`) — decision + change-digest
  binding, approver-set/quorum eligibility, author self-approval refusal,
  expiry auto-deny sweeper, and generation reuse: re-evaluating identical spec
  bytes reuses the resolved approval (approved stays approved; denied or
  expired stays decided; a pending window re-shaped by a policy change is
  superseded).
- **Condition writer** (`internal/kubecond`) — stamps `PolicyCompliant` (and
  approval outcomes) on the matched operator CRs post-admission with digest
  guards and scoped RBAC: per-namespace RoleBindings bound to the release
  namespace when `conditionWriter.namespaces` is empty, an explicit list to
  override, or `conditionWriter.clusterScoped` for a cluster-wide binding.
- **Runtime policy** (`internal/runtimepolicy`) — compiles per-agent runtime
  policy documents from the latest allow rows and serves them over mTLS to
  allowlisted principals (`GATE_POLICY_CLIENTS`), with run-lease resolution
  through SandboxRun CRs.
- **Audit anchoring and retention** (`internal/anchor`,
  `cmd/gate-retention`) — nightly `(head_hash, head_length)` anchors to an
  append-only file or HTTPS sink with receipts in `gate.audit_anchors`,
  hourly tail (10k) and weekly full verification, freshness grace defaulting
  to 2 h and capped at 24 h (stale anchors fail admission closed), `verification_failed` events,
  and an explicit operator retention CLI (24-month default, dry-run unless
  `--apply`, audited in Core with `io.weftplane.audit.retention_pruned`).
- **HA operations** — 2 replicas by default with a PDB (`minAvailable: 1`),
  leader election over `coordination.k8s.io/v1` Leases for background
  controllers (all replicas serve admission/eval), optional HPA (CPU plus
  opt-in admission-latency metric), real `/readyz` checks (datastore,
  compiled policy set, writable chain, and leader-election rounds when
  enabled; leader readiness is debounced against single-round failures), and
  Prometheus `gate_*` metrics on `/metrics` (including leader-election
  health/errors and condition-stamp write latency). Release images and OCI charts are keyless
  cosign-signed; images carry SPDX JSON SBOM and SLSA-lite provenance attestations
  (verified in-workflow), and each release publishes a GitHub release with the chart
  package attached (shared `component-release.yml` workflow, which requires a
  successful `ci.yml` push run on `main` for the tagged commit before
  publishing).
- **Input clients** — mTLS ConnectRPC identity/quota clients to Core and direct
  Registry C2 record reads, cached with fail-closed staleness bounds. Approval
  transitions and audit-retention events export as CloudEvents to Core when
  Core is configured.

## Install

Pinned OCI chart and image (current release 1.0.8):

```sh
helm pull oci://ghcr.io/weftplane/weftplane-gate --version 1.0.8
helm install weftplane-gate ./weftplane-gate-1.0.8.tgz \
  -n weftplane-system --create-namespace --values values.yaml
```

See the [chart README](chart/README.md) for required values (`registry.url`,
`core.url`, TLS/mTLS secrets, Postgres DSN), trust material, policy packs,
anchoring, retention, and operations.

Database upgrades: fresh default umbrella installs let `wp_gate` (owner of
schema `gate`) self-migrate at Gate startup. Least-privilege, external, or
pre-provisioned databases require a **manual admin step** before upgrading
Gate: apply the idempotent migration
[`migrations/001_gate_schema.sql`](migrations/001_gate_schema.sql) as a
database admin. The chart does not run migrations, and Gate's startup DDL
never grants itself database/schema privileges; the migration creates or
repairs the shipped tables and grants the Gate role `CONNECT, CREATE` on
the database, `USAGE, CREATE` on schema `gate`, the required table
privileges, and sequence access.

## Documentation

- [docs/design-gate.md](docs/design-gate.md) — component design, §11
  intentional deferrals (Rego bundles, per-cluster defense-in-depth, network
  Rekor mirror, approval delegation, Console authoring)
- [chart/README.md](chart/README.md) — Helm values, VWC wiring, HA, metrics,
  anchoring, and retention operations
- [CHANGELOG.md](CHANGELOG.md) — release history
- [api/openapi.yaml](api/openapi.yaml) — documented HTTP surface; ops-only
  `/readyz` and `/metrics` declare the ops server explicitly
- [migrations/001_gate_schema.sql](migrations/001_gate_schema.sql) —
  idempotent Gate schema/grant migration for admin upgrades
- [Weftplane platform](https://github.com/weftplane/weftplane) — umbrella
  repository and cross-component design

## Development

```sh
gofmt -w internal cmd
go build ./... && go vet ./... && go test ./...
# Full durable-store contract tests need Postgres:
GATE_TEST_PG_DSN=postgres://gate:gate@localhost:55432/gate?sslmode=disable \
  go test -race ./...
helm lint chart
helm template gate chart --set tls.secretName=tls-test
helm template gate chart --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000
```

Ports (§7.2): `9443` (`ADMIT_PORT` overrides) serves the admission webhook
`POST /admission` (cert-less only while the dedicated webhook listener is
inactive; verified mTLS peers keep this path), the eval API, decision/audit
reads (including `/v1/audit/anchors`), the ConnectRPC services, and liveness
`GET /healthz`; `8081` (`PORT` overrides) serves ops (`/healthz`, `/readyz`,
`/metrics`); `9444` (`WEFTPLANE_GATE_WEBHOOK_ADDR` overrides, default
`:9444`) is the dedicated admission-webhook HTTPS listener, started only
when `WEFTPLANE_GATE_WEBHOOK_TLS_CERT` and
`WEFTPLANE_GATE_WEBHOOK_TLS_KEY` are set; it serves only `POST /admission`
and 404s every other path (TLS without client certs). Both listeners cap
`POST /admission` bodies at 4 MiB (`http.MaxBytesReader`); an oversized body
is denied fail-closed with an AdmissionReview `allowed: false`,
`status.code: 413`, HTTP 200. The 9444 HTTPS server sets
`ReadHeaderTimeout` 5s, `ReadTimeout` 30s, `WriteTimeout` 30s, and
`IdleTimeout` 60s. When the dedicated webhook TLS is active, cert-less
`POST /admission` on 9443 is refused (401); with the webhook TLS env unset
the legacy cert-less 9443 behaviour is preserved. The chart generates that
listener's CA + leaf in-chart, pins the CA as the VWC `caBundle`, and adds a
pod-template `checksum/webhook-cert` annotation so cert rotation rolls the
pods. The cert is auto-created if the Secret is absent, reused via lookup
when present, and is NOT auto-renewed (`webhook.certValidityDays` default
825 / `webhook.caValidityDays` default 3650); manual rotation is deleting the
Secret plus `helm upgrade` (regenerates the pair, updates `caBundle`
atomically, rolls the pods); expect matched writes to be denied under
`failurePolicy: Fail` from the `caBundle` switch until the rolling restart
completes, so rotate in a maintenance window. On a fresh install the
checksum annotation and the resource render mint separate random pairs, so
the first later upgrade performs one rolling restart. The 9443
platform-signed serving cert is unchanged. NetworkPolicy sources are split by listener: `9443` admits only
namespace peers (`allowReleaseNamespace` + `allowedPeerNamespaces`); the
webhook port `9444` admits only `apiserverIngressCIDRs` /
`apiserverIngressAllowAny`. CIDR lists are strictly validated at render
(malformed entries fail; a `/0` catch-all requires the matching `allowAny:
true`; empty lists render no rule).
`/readyz` returns 503 unless the datastore is reachable, the compiled policy
set is loaded, the audit chain is writable, and (when leader election is
enabled) leader-election lease rounds are healthy; Registry/Core stay out of
readiness so input outages deny admission with a cause instead of hiding the
signal. TLS material comes from `WEFTPLANE_GATE_TLS_CERT`/`_KEY` (both or
neither; plaintext with a warning when unset). `WEFTPLANE_GATE_CLIENT_CA`
enables client mTLS: eval, audit, approvals, and ConnectRPC require a
verified peer (without a client CA only `/healthz` — plus the cert-less
webhook while the dedicated webhook listener is inactive — answer).

Policy packs load once at startup from `GATE_POLICIES_FILE`; without them the
baseline invariants plus default-deny still enforce. Verification roots come
from `WEFTPLANE_GATE_KEYRING`/`_REKOR`/`_FULCIO` (PEM paths) and the OCI
backend from `WEFTPLANE_GATE_OCI_BACKEND` (with optional
`WEFTPLANE_GATE_OCI_USER`/`_PASSWORD`). `GATE_REGISTRY_URL` supplies Registry
C2 records and `GATE_CORE_URL` the Core identity/quota API; unset, those
inputs are unavailable and admissions deny fail-closed. `GATE_POSTGRES_URL`
selects the durable Postgres approval/audit stores (absent = in-memory;
configured but unreachable fails startup). The condition writer is enabled
with `GATE_CONDITION_WRITER=on` (off by default in the binary; the chart
enables it and binds its RBAC in the release namespace by default —
`conditionWriter.namespaces` overrides, `conditionWriter.clusterScoped=true`
binds cluster-wide), and namespace-class resolution with `GATE_NAMESPACE_CLASS=on`.

Operations controls: `GATE_ENFORCED` defaults to true; `false` runs advisory
Gate-lite mode with a security warning. `GATE_LEADER_ELECTION=on` elects one
replica for background controllers via `GATE_LEASE_NAME` in
`GATE_LEASE_NAMESPACE` (identity `GATE_LEASE_IDENTITY` or `POD_NAME`);
lease-round failures surface immediately on
`gate_leader_election_healthy` / `gate_leader_election_errors_total`, while
`/readyz` (`leader-election` check) fails only after 3 consecutive failed
rounds or failures past the renew deadline without a successful round.
Anchoring is configured with `GATE_ANCHOR_SINK_URL` (optional
`GATE_ANCHOR_SINK_TOKEN`) or `GATE_ANCHOR_SINK_FILE` (chart file sinks set
`anchor.persistence.fsGroup`, default `65532`, for PVC writes), plus
`GATE_ANCHOR_INTERVAL`, `GATE_ANCHOR_RETRY_INTERVAL`, `GATE_ANCHOR_GRACE`,
`GATE_ANCHOR_TAIL_INTERVAL`, `GATE_ANCHOR_TAIL_SIZE`, and
`GATE_ANCHOR_FULL_INTERVAL`. The image also ships
`/weftplane-gate-retention` (dry-run by default; `--months`, `--before`,
`--apply`; `GATE_POSTGRES_URL` required, `GATE_CORE_URL` required for
`--apply`). Shutdown is graceful on SIGTERM/SIGINT.

## License

[Apache-2.0](LICENSE).
