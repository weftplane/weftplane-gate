# weftplane-gate — Changelog

Policy enforcement: admission webhook, cosign verification, approval
workflow, and runtime-policy distribution.

## v1.0.7 (2026-12-30)

### Added

- **Ops machinery (design-gate §4.2, §7.2, §9).** The chart defaults to
  two replicas with a `PodDisruptionBudget` (`minAvailable: 1`), leader
  election for background controllers over `coordination.k8s.io/v1` Leases
  while every replica serves admission, optional T3 HPA (`autoscaling.*`,
  CPU baseline plus opt-in admission-latency metric), real `/readyz`
  checks (datastore reachable, compiled policy set loaded, audit chain
  writable), and `/metrics` exposing the specified Prometheus `gate_*`
  metric set (decisions, admission duration, input staleness, compile and
  Rego errors, active set hash, chain-head age, pending approvals,
  condition-stamp write lag, publish-state cache hit ratio, verification
  failures).
- **`gate.enforced` / `GATE_ENFORCED`.** `false` runs advisory (Gate-lite)
  mode: binding verdicts are recorded with `would_decision` but always
  allowed, the process logs a SECURITY WARNING, and the chart suppresses
  the `ValidatingWebhookConfiguration`. Intended for standalone installs
  only.
- **Audit anchoring and verification (§4.2, §6.8).** Nightly anchors
  publish `(head_hash, head_length)` to an append-only file or HTTPS sink
  and store receipts in `gate.audit_anchors`; the leader-elected runner
  performs hourly tail (10k) and weekly full scans, stores the chain prune
  boundary in `gate.chain_state`, enforces interval + freshness grace
  (default 2h, capped at 24h; 26h alert shape; stale anchors fail admission
  closed), emits
  `io.weftplane.audit.verification_failed` on failure, and `GET
  /v1/audit/anchors` verifies anchors on read. Chart values: `anchor.*`,
  `verifier.*`.
- **Explicit retention tool.** New `/weftplane-gate-retention` binary
  (default 24 months, dry-run unless `--apply`) prunes chained decisions
  and terminal approvals through the Postgres stores and emits an audited
  `io.weftplane.audit.retention_pruned` event to Core. Never a silent
  background job; chart value `retention.months`.
- **Release hardening.** Release workflow now signs the image and OCI
  chart with keyless cosign and attaches a CycloneDX SBOM attestation to
  the image digest.
- **Policy packs:** rules reject `type: rego` with an explicit
  deferred-design message (CEL remains the supported type); `severity`
  is validated and part of the active set hash. Chart value
  `networkPolicy.opsIngressCIDR` makes the ops-port ingress source
  explicit (default `0.0.0.0/0`: kubelet probes and scrapers).

### Fixed

- **AgentRelease condition stamps:** the status subresource PUT 422'd
  (`status.revision` / `status.appliedFleetRevision`: Required value)
  whenever Gate stamped a condition on a freshly created AgentRelease
  whose status was still empty, so `ApprovalPending` / `PolicyAllowed`
  conditions never landed. The splice now seeds the missing pair on
  AgentRelease status writes (`revision` from the live
  `metadata.generation`, `appliedFleetRevision` 0) — the same floor the
  operator's `maintainRevisions` writes — and preserves values the
  operator already set; other kinds are unchanged.
- **Spurious missed-stamp on deleting CRs:** deleting a finalized CR is an
  UPDATE through the webhook (`metadata.deletionTimestamp` set), and Gate
  re-scheduled a condition stamp for it after the object was gone — the
  writer retried the GET five times and logged "condition stamp failed;
  missed-stamp window" (three WARNs per E2E run). Admission still
  evaluates and records the deletion update, but condition stamps
  (`PolicyAllowed` / `ApprovalPending` / `Approved` / `Denied` / `Expired`)
  are now skipped when the reviewed object carries `deletionTimestamp`.
- **Core-forwarded actor binding (eval and approve):** the verified
  `sa/core` peer (CN or SPIFFE URI) is Core's authenticated proxy and may
  forward an end-user principal in `X-Weftplane-Actor-Id`; Gate previously
  rejected every header that differed from the peer identity, so Core's
  publish pre-check and approval decide calls failed `401`. Every other
  verified peer still must name itself, and cert-less callers stay refused.
- **Publish pre-check evaluation:** `eval_point=publish` now evaluates
  publish-point pack rules without applying the admission baseline
  invariants (digest pin on a CR, Registry publish-state, deploy
  visibility, k8s identity mapping), which cannot hold for an artifact that
  does not exist yet. The default-deny backstop still denies when no
  publish rule matches; an unmapped Core actor keeps the supplied workspace
  in the decision row.
- **Anchor runner startup:** `Runner.Run` now executes due work immediately
  before entering the ticker loop, so the full scan on leader start no
  longer waits up to the ticker interval (the test no longer masks the
  delay with a 5 ms retry).
- **Metrics observability:** advisory/shadow decisions are labeled
  `decision="would-<decision>"` (preserving rule IDs and original would
  reason) instead of masquerading as binding `allow`/`approved`;
  superseded `gate_policy_active_set_hash` series are deleted rather than
  zeroed; `gate_audit_chain_head_age` and `gate_approval_pending_count`
  expose `NaN` on store errors instead of `0`.
- **HA leader election:** lease-round failures surface immediately on
  `gate_leader_election_healthy` / `gate_leader_election_errors_total`,
  while the `/readyz` `leader-election` check is debounced — it fails only
  after 3 consecutive failed rounds or when rounds have failed past the
  renew deadline without a successful round, so a single transient failed
  round does not flip readiness.
  Leader-election RBAC is tightened to `get`/`create`/`update` on Leases
  in the lease namespace only (unused Events, ConfigMaps, and Namespace
  RBAC removed).
- **Chart PVC anchoring:** `anchor.persistence.fsGroup` (default `65532`)
  now renders pod `fsGroup` for file sinks so UID 65532 can write a PVC.
- **Anchors API:** `GET /v1/audit/anchors` caps `limit` at 100 and rejects
  larger values with HTTP 400; OpenAPI documents the bound.
- **Database migration:** added the idempotent admin migration
  `migrations/001_gate_schema.sql` covering `gate.decisions`,
  `gate.approvals`, `gate.chain_state`, `gate.audit_anchors`, ownership,
  and the least-privilege Gate role grants. Manual admin upgrade/grants
  requirement is documented in README, chart README, and NOTES: the chart
  does not run migrations and Gate's startup DDL never grants itself
  database/schema privileges (fresh default umbrella installs already let
  `wp_gate` self-migrate).
- **Condition-write lag metric accuracy:** `gate_condition_write_lag_seconds`
  keeps its name for Prometheus compatibility and now documents accurately
  that it measures the most recently landed condition stamp write (GET →
  status PUT, including bounded retries), not end-to-end
  decision-to-condition lag; help text, design doc, and chart README match.
- **Chart pod-spec fix:** `imagePullSecrets` now renders at the pod spec
  (`spec.template.spec.imagePullSecrets`) instead of nested under the
  container where Kubernetes ignored it.
- **Docs/openapi/image metadata:** retention examples use a past cutoff;
  OpenAPI top-level server is 9443 only with path-level server overrides
  for `/healthz` (8081 and 9443), `/readyz`, and `/metrics` (8081 only);
  Dockerfile header no longer says "Phase 1 skeleton image"; `chart/Chart.yaml`
  drops the unsupported `license` field that triggered Helm's strict-parse
  warning.
- **Docs/chart:** `CHANGELOG.md` v1.0.5 named the non-existent
  `existingPolicyPackConfigMap` value; the actual value is
  `policyPacksConfigMap`. Stale "v1.0.0 ships Gate-lite mode" framing was
  removed from `docs/design-gate.md`, and §11 deferral status is now
  explicit.
- **Chart README:** pinned OCI install commands added; ops-port
  NetworkPolicy wording corrected to match the default any-source rule
  (pin `opsIngressCIDR` per cluster).
- **`internal/approval/pgstore`:** replaced the stale "FK deferred to
  audit-chain slice" comment with the actual invariant (the approval is
  bound before its decision row exists; the decision evidence carries
  `approvalId`; the cross-store FK is intentionally absent).

## v1.0.6 (2026-12-16)

### Fixed

- **Approval reuse for a decided generation.** A require-approval
  re-evaluation of the same spec bytes previously opened a fresh pending
  approval even when that exact change was already approved, denied, or
  expired — the operator's own metadata writes (the digest-set annotation)
  re-enter admission at the same spec digest, so every approved deploy
  parked a new approval and waited for another human decision. `Observe`
  now reuses the resolved approval for the same (subject, change digest,
  approver set, quorum): an approved change stays approved, a denied or
  expired one stays decided (the remedy is a new generation, not a fresh
  window over identical bytes). A pending approval whose window was
  re-shaped by a policy change is superseded instead of reused.
- The admission path stamps the satisfied condition for the reused
  approval (guarded by the live-spec digest check) and records the reuse
  with `reason=approved`; it no longer emits a duplicate
  `approval.requested` event for an already-decided generation.

Install: `helm pull oci://ghcr.io/weftplane/weftplane-gate --version 1.0.6`
(image tag `v1.0.6`).

## v1.0.5 (2026-12-12)

### Added

- **Chart: policy packs from values or an existing ConfigMap.** The chart
  can render `policies/packs.json` inline from `policyPacks` values, or
  mount an operator-managed ConfigMap via `policyPacksConfigMap`;
  the CEL example and namespace note in the chart README were corrected.

Install: `helm pull oci://ghcr.io/weftplane/weftplane-gate --version 1.0.5`
(image tag `v1.0.5`).

## v1.0.4 (2026-12-10)

### Fixed

- **Admission: honor `request.dryRun`.** The VWC declared `sideEffects:
  None` while the handler wrote a decision row (and, for
  require-approval, bound an approval and compiled runtime documents) on
  every admission — so `kubectl --dry-run=server` mutated Gate state.
  The handler now decodes `dryRun`, still evaluates and returns the
  verdict, and skips the write-ahead row, approval binding, condition
  stamp, and runtime-doc compile on dry runs. The VWC now declares
  `sideEffects: NoneOnDryRun` to match.
- **Admission: bound total input resolution.** The sequential input fan-in
  (identity, namespace class, registry record, quota, verification,
  referrals) ran per-input 2 s budgets whose sum could pass the 10 s VWC
  timeout, so the apiserver could abort before Gate returned its own
  fail-closed deny. A shared 8 s evaluation budget now caps the whole
  fan-in, leaving room for the write-ahead record and the response.
- **Chart: NOTES.txt warns when enforcement renders nothing.** With
  `webhook.enabled=true` and an empty `tls.secretName` the chart renders
  no VWC; install output now says so explicitly instead of leaving the
  cluster silently ungated.
- **Docs:** corrected the claim that `failurePolicy: Fail` only bites once
  the Service has endpoints (it denies matched writes from the moment the
  VWC exists, endpoints or not), and recorded the VWC as a regular
  resource rather than a readiness-gated post-install hook.

Install: `helm pull oci://ghcr.io/weftplane/weftplane-gate --version 1.0.4`
(image tag `v1.0.4`).

## v1.0.3 (2026-12-10)

### Fixed

- **Chart: ship the admission `ValidatingWebhookConfiguration`.** The
  chart previously created no VWC, so kube-apiserver never routed
  `agents.weftplane.io` writes to Gate and `PolicyCompliant` was never
  stamped. The chart now renders `weftplane-gate-policy.weftplane.io`
  (owner annotation `weftplane.io/webhook-owner: gate`, `failurePolicy:
  Fail`, `CREATE`/`UPDATE` on `agentreleases`, `agentdefinitions`, and
  `mcpartifacts`) whenever `webhook.enabled` and `tls.secretName` are set.
  It is a regular resource, not a post-install hook; `caBundle` is copied
  from `ca.crt` in the pre-provisioned TLS secret.
- **Audit: no-rules allows no longer fail closed.** `pgaudit.Append` now
  canonicalizes nil `RuleIDs`/`PolicyIDs` to empty slices before hashing
  and insert, so a no-rules allow stores `{}` in the `NOT NULL` arrays
  instead of `NULL` and no longer denies with `audit write failed;
  denying fail-closed`. The entry hash is unchanged (nil and empty already
  hash identically).

Install: `helm pull oci://ghcr.io/weftplane/weftplane-gate --version 1.0.3`
(image tag `v1.0.3`).

## v1.0.1 (2026-12-05)

Re-cut from the consolidated post-GA main; republishes the component's
image and chart from current source. No functional changes in this cut.

Install: `helm pull oci://ghcr.io/weftplane/weftplane-gate --version 1.0.1`
(image tag `v1.0.1`).

## v1.0.0

## Added

- C5 admission webhook with the advisory eval API, policy decision
  combinator, and write-ahead decision recording; denies carry the
  request uid and truthful quota dimensions.
- Gate-local cosign bundle verification with embedded roots; referral
  graphs are verified with a non-disableable baseline
  (`gate.baseline.referrals-verified`).
- Approval workflow: §5.6 binding invariants on a CAS state machine,
  ApprovalService ConnectRPC on :9443, require-approval park posture,
  and invariant-5 rows exported as CloudEvents at-least-once.
- §6.4 PolicyCompliant condition writer: stamps conditions via an
  in-cluster writer with scoped RBAC (chart-wired, on by default).
- Runtime-policy distribution (weftplane.runtimepolicy.v1): compiled
  documents served from a hydrated map, mTLS peer principals, and
  `GATE_POLICY_CLIENTS` allowlisting (chart-gated on the client CA).
- Client-CA verification on the :9443 listener; real Core
  identity/quota clients; publish-state pull with 60s/10s cache.
- Durable Postgres slice for approvals and audit with ns-truncated
  chain-hash verification.

## Fixed

- TLS settings are validated set-together, including the both-set case.
- Shared artifact pins are denied (not silently stripped) with
  deterministic boot re-derivation.
- Pinless-inline AgentDefinitions and digestless remote/stdio
  MCPArtifacts are exempt from the digest baseline; the canonical
  digest-pin annotation key is accepted.
- SubAgent referrals are gate-verified; host-ful repo values are
  stripped at ingest.
- Negative-zero spec integers are refused at bind; a 2MiB response cap
  and DNS-1123 subject guard protect the admission path.

## Security

- Decide/approval and the eval surfaces (JSON + ConnectRPC) bind the
  asserted actor to the verified mTLS peer: a forwarded actor header
  must agree with the peer identity, and cert-less callers are refused
  outright.
- The verified-peer requirement is unconditional — the
  identity-bearing :9443 surfaces (eval, audit reads, approvals,
  ConnectRPC) refuse rather than serve unauthenticated (`/healthz`
  stays outside the wrapper), and a verified peer must carry an
  extractable principal: trusted leaves with no URI SAN and empty CN
  are refused at the wrapper.
- The chart ships a default-deny NetworkPolicy (9443 from
  kube-apiserver + mTLS peers, 8081 probes, backend egress + DNS);
  the admission self-write short-circuit honors UPDATE only, so a
  body-supplied username on CREATE cannot skip evaluation.
