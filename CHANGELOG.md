# weftplane-gate — Changelog

Policy enforcement: admission webhook, cosign verification, approval
workflow, and runtime-policy distribution.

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
