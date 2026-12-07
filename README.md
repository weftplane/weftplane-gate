# weftplane-gate

The policy decision point of the [Weftplane](https://github.com/weftplane/weftplane)
platform: fail-closed admission for `agents.weftplane.io` resources, Gate-local
signature verification, the policy rule DSL (versioned CEL built-ins; Rego
bundles are specified in the design and planned), and the hash-chained
decision/audit chain.

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform.

## Status

**v1.0.1.** Implemented per [docs/design-gate.md](docs/design-gate.md):

- **Decision records + audit chain** (`internal/audit`) — §4.1 rows, §4.2
  write-ahead hash chain (`entry_hash = sha256(prev ‖ canonical payload)`,
  completion excluded), canonical-JSON evidence, chain verifier.
- **Gate-local signature verification** (`internal/verify`) — cosign bundle
  v0.3 via referrer tags, DSSE (ed25519/ECDSA/RSA), RFC 9162 inclusion
  proofs + Rekor checkpoints, bundled roots, digest re-hashing, and the
  §5.8 config-media-type check. Trust anchors and execution are Gate's own;
  Registry `cosign_status` is evidence only.
- **CEL policy set** (`internal/policy`) — the eight §5.3 built-ins, the
  eight baseline invariants (non-disableable), the §5.2 combinator
  (deny > require-approval > allow > default-deny), 100 ms rule timeouts,
  4 KiB / cost-budgeted expressions, audit-mode `would_decision`.
- **Admission surface** (`internal/admission`) — `POST /admission` webhook
  (deploy-admission, binding), `POST /v1/eval` advisory eval API
  (publish/promotion/deploy-precheck/fleet-preflight), decision/audit reads
  (`GET /v1/audit/tail`, `/v1/audit/verify`), write-ahead decision
  recording (audit-write failure ⇒ deny `fail-closed-audit`), self-write
  short-circuit (§5.1).
- **Approval workflow** (`internal/approval`) — the §5.6 approval service:
  decision + change-digest binding, author self-approval refusal, expiry
  auto-deny, Postgres-backed store.
- **Runtime-policy compilation** (`internal/runtimepolicy`) — per-agent
  runtime policy documents (§5.9) for the Gateway.
- **Core and Registry clients** — mTLS ConnectRPC identity/quota clients to
  Core and direct Registry C2 record reads (publish state, verification
  metadata), cached with fail-closed staleness bounds; the in-process stubs
  remain as test fixtures.

## Documentation

- [docs/design-gate.md](docs/design-gate.md) — component design

## Development

```sh
go build ./... && go vet ./... && go test ./...
```

Ports (§7.2): `9443` = admission webhook + eval API + decision reads (TLS
via `WEFTPLANE_GATE_TLS_CERT`/`_KEY`; plaintext with a warning when unset),
`8081` = ops (`/healthz`, `/readyz`; `PORT` overrides). Policy packs load
from `GATE_POLICIES_FILE`; without them the baseline + default-deny still
enforce. Verification roots come from `WEFTPLANE_GATE_KEYRING`/`_REKOR`/
`_FULCIO` (PEM) and the backend from `WEFTPLANE_GATE_OCI_BACKEND`. Shutdown
is graceful on SIGTERM/SIGINT.

## License

[Apache-2.0](LICENSE).
