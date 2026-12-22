# weftplane-gate

The policy decision point of the [Weftplane](https://github.com/weftplane/weftplane)
platform: fail-closed admission for `agents.weftplane.io` resources, Gate-local
signature verification, CEL policy packs and baseline invariants, the approval
workflow, runtime-policy compilation, and the hash-chained decision/audit chain.

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform.

## What it does

- **Admission** (`POST /admission`) — validating webhook for
  `agents.weftplane.io` (`agentreleases`, `agentdefinitions`, `mcpartifacts`;
  `failurePolicy: Fail`). Denies fail-closed on unavailable inputs or
  audit-write failure, honors `request.dryRun`, bounds input resolution with a
  shared 8 s budget, and short-circuits Gate's own condition/annotation writes.
- **Gate-local signature verification** (`internal/verify`) — cosign bundle
  v0.3 via referrer tags, DSSE, RFC 9162 inclusion proofs + Rekor checkpoints,
  bundled roots, digest re-hashing, config media-type check, and SAN identity
  allowlist. Registry `cosign_status` is evidence only.
- **CEL policy engine** (`internal/policy`) — versioned built-in set
  (`gate.weftplane.io/v1`), non-disableable baseline invariants, hard/audit
  packs, combinator precedence `deny > require-approval > allow >
  default-deny`, 100 ms per-rule timeout, 4 KiB / cost-budgeted expressions,
  and audit-mode `would_decision`.
- **Eval and audit surfaces** — `POST /v1/eval` advisory eval API
  (`publish`, `promotion`, `deploy-precheck`, `fleet-preflight`),
  `GET /v1/audit/tail`, `GET /v1/audit/verify`, and the `GateService` /
  `ApprovalService` / `RuntimePolicyService` ConnectRPC surfaces. Decisions are
  write-ahead, hash-chained records with canonical-JSON evidence.
- **Approval workflow** (`internal/approval`) — decision + change-digest
  binding, approver-set/quorum eligibility, author self-approval refusal,
  expiry auto-deny sweeper, and generation reuse: re-evaluating identical spec
  bytes reuses the resolved approval (approved stays approved; denied or
  expired stays decided; a pending window re-shaped by a policy change is
  superseded).
- **Condition writer** (`internal/kubecond`) — stamps `PolicyCompliant` (and
  approval outcomes) on the matched operator CRs post-admission with digest
  guards and scoped RBAC; optional cluster-scoped binding.
- **Runtime policy** (`internal/runtimepolicy`) — compiles per-agent runtime
  policy documents from the latest allow rows and serves them over mTLS to
  allowlisted principals (`GATE_POLICY_CLIENTS`), with run-lease resolution
  through SandboxRun CRs.
- **Input clients** — mTLS ConnectRPC identity/quota clients to Core and direct
  Registry C2 record reads, cached with fail-closed staleness bounds. Approval
  transitions export as CloudEvents to Core when Core is configured.

## Documentation

- [docs/design-gate.md](docs/design-gate.md) — component design

## Development

```sh
go build ./... && go vet ./... && go test ./...
```

Ports (§7.2): `9443` (`ADMIT_PORT` overrides) serves the admission webhook
`POST /admission`, the eval API, decision/audit reads, the ConnectRPC services,
and liveness `GET /healthz`; `8081` (`PORT` overrides) serves ops
(`/healthz`, `/readyz`). TLS material comes from
`WEFTPLANE_GATE_TLS_CERT`/`_KEY` (both or neither; plaintext with a warning
when unset). `WEFTPLANE_GATE_CLIENT_CA` enables client mTLS: the cert-less
apiserver webhook always reaches `POST /admission`, while eval, audit,
approvals, and ConnectRPC require a verified peer (without a client CA only
the webhook and `/healthz` answer).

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
enables it), and namespace-class resolution with `GATE_NAMESPACE_CLASS=on`.
Shutdown is graceful on SIGTERM/SIGINT.

## License

[Apache-2.0](LICENSE).
