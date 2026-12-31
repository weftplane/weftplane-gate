# Weftplane Gate — Design

> Design record for weftplane-gate. Platform-wide context: [design-platform.md](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md). Sibling records: [design-core.md](https://github.com/weftplane/weftplane-core/blob/main/docs/design-core.md), [design-registry.md](https://github.com/weftplane/weftplane-registry/blob/main/docs/design-registry.md), [design-operator.md](https://github.com/weftplane/weftplane-operator/blob/main/docs/design-operator.md), [design-fleet.md](https://github.com/weftplane/weftplane-fleet/blob/main/docs/design-fleet.md), [design-gateway.md](https://github.com/weftplane/weftplane-gateway/blob/main/docs/design-gateway.md).

---

## 1. Purpose

Gate (`weftplane-gate` repo) is the platform's **policy decision point**. The platform design ([design-platform.md](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md)) assigns it a fixed evaluation-point set and nothing else:

1. **Publish** — artifact shape, licenses, signing, SBOM (Core sequences the call; §6.2).
2. **Promotion/Curation** — reviewer rules for `verified`/`featured` transitions (Core sequences; Registry records the requested transition, §6.2).
3. **Deploy/Admission** — validating webhook on `agents.weftplane.io` CRs: signature verification, digest pins, image allowlists, budget limits, workspace quotas (§6.1). This is the **sole authoritative enforcement** (`failurePolicy: Fail`, §5.1).
4. **Runtime** — model/tool allowlists, token budget caps, egress targets are *enforced by the Gateway*; Gate compiles and distributes the per-agent runtime policy (§5.9).

Gate also owns: the **decision record + audit chain** (the `gate` schema, single writer — §4), the **approval workflow** (require-approval → pause → approve → unblock), the **decision-id annotation and Gate-owned `PolicyCompliant`/`Verified` condition writes** (post-admission by Gate's controller, never at admission — §4.3), and **publish-pending visibility at admission** (§5.7).

Non-goals: Gate never stores artifacts (the Registry does), never interprets CRs into runtime resources (the Operator does), never sequences its own callers (Core is the hub, §6.3), and never executes agents (§2.2). Core's pre-checks are advisory by contract — Gate's webhook is the enforcement point (§6.5).

## 2. Goals and Non-Goals

### 2.1 Goals

| # | Goal | Trace |
|---|---|---|
| G1 | Fail-closed admission on `agents.weftplane.io` CRs with `failurePolicy: Fail`; every deny names the failing or unevaluated rules | §5.1, §6.5 |
| G2 | Decision semantics fixed platform-wide: any deny overrides any allow; require-approval holds the action; no matching policy ⇒ deny | §5.2 |
| G3 | Complete policy contract: CEL built-in DSL (versioned set), Rego bundle escape hatch, webhook contract, decision-id annotation, Gate-owned condition writes, publish-pending visibility at admission | §5, §5.7 |
| G4 | Independent verification at admission: Gate runs its own cosign verification with bundled roots; Registry metadata is evidence, not authority | §5.8 |
| G5 | Approval workflow bound to decision ID + change digest; change author cannot self-approve; expiry auto-denies; every transition audited | §5.6, §4.2 |
| G6 | Zero-loss policy-decision audit: write-ahead, hash-chained, externally anchored, least-privilege DB role, `request_id` correlation with Core's chain | §4.1, §4.2 |
| G7 | Topology-explicit: which Gate mode ships in T0–T3, per-cluster Gate as defense-in-depth only | §3.2 |
| G8 | Admission p99 ≤ 500 ms with warm caches; webhook timeout budget 10 s never exceeded | §5.1, §8 |

### 2.2 Non-Goals

| # | Non-goal | Reason |
|---|---|---|
| NG1 | No mutating admission. Decision-id and conditions are written **post-admission** by Gate's controller | §4.3 |
| NG2 | No policy authoring UI/UX (Console) and no policy *storage* outside `AgentPolicy` CRs + compiled cache | §11 |
| NG3 | No artifact catalog, search, or verification *recording* (Registry records; Gate decides) | design-registry.md §1 |
| NG4 | No direct Registry→Gate or Gate→Fleet calls in the orchestration path — Core sequences; Gate's Registry reads are metadata pulls, not orchestration | §6.3, §3.3 |
| NG5 | No runtime enforcement (egress blocking, budget shedding). Gateway enforces; Gate compiles policy | §1 evaluation point 4 |
| NG6 | No Kubernetes RBAC replacement. Gate layers policy on top of RBAC; unmapped principals deny at admission (deny-by-default bridge) | §5.2 |

## 3. Architecture

### 3.1 Component decomposition

```
                     kube-apiserver (agents.weftplane.io)
                       │ AdmissionReview (VWC, Fail)      ▲ watches CRs + AgentPolicy
                       ▼                                  │ status/annotation patches (SSA, field mgr weftplane-gate)
        ┌─────────────────────────────────────────────────────────────┐
        │                       weftplane-gate                        │
        │ ┌─────────────────────────────────────────────────────────┐ │
        │ │ admission handler: identity map → input fan-in →        │ │
        │ │ rule eval (CEL/Rego) → combinator → decision record →   │ │
        │ │ verdict (fail-closed)                                   │ │
        │ └─────────────────────────────────────────────────────────┘ │
        │ ┌──────────────┐ ┌──────────────┐ ┌───────────────────────┐ │
        │ │ policy       │ │ verification │ │ decision/audit writer │ │
        │ │ compiler     │ │ engine       │ │ (write-ahead, chain)  │ │
        │ │ (CR → CEL/   │ │ (cosign,     │ └───────────────────────┘ │
        │ │  Rego cache) │ │ SBOM/SLSA,   │ ┌───────────────────────┐ │
        │ └──────────────┘ │ scan age)    │ │ status controller     │ │
        │ ┌──────────────┐ └──────────────┘ │ (decision-id,         │ │
        │ │ publish-state│ ┌──────────────┐ │  PolicyCompliant,     │ │
        │ │ cache        │ │ approval     │ │  Verified)            │ │
        │ │ (digest→state│ │ service      │ └───────────────────────┘ │
        │ │  ≤ 60 s)     │ └──────────────┘ ┌───────────────────────┐ │
        │ └──────────────┘ ┌──────────────┐ │ runtime-policy distro │ │
        │ ┌──────────────┐ │ input cache  │ │ (Gateway consumer)    │ │
        │ │ eval API     │ │ (quotas,     │ └───────────────────────┘ │
        │ │ (advisory,   │ │  mappings,   │ ┌───────────────────────┐ │
        │ │  Core calls) │ │  verify)     │ │ anchor job + verifier │ │
        │ └──────────────┘ └──────────────┘ └───────────────────────┘ │
        └───────┬──────────────┬───────────────┬──────────────────────┘
          mTLS  │Core:9443     │Registry:9443  │OCI backend :443 (digest pulls)
                │mapping+quota │verify/        │Rekor/Fulcio (bundled roots;
                └──────────────┴───────────────┴─ offline: no network)
                                   │
                          Postgres `gate` schema (single writer, least-privilege
                          role grants + guarded completion UPDATE; explicit prefix retention)
```

| Module | Responsibility | Notes |
|---|---|---|
| Admission handler | Validate `AdmissionReview`, resolve identity (Core mapping), fan in inputs, evaluate, combinate, record, respond | Synchronous; 10 s VWC timeout; internal budget 8 s |
| Policy compiler | Watch `AgentPolicy` CRs → compile CEL (typed context), verify + load Rego bundles; versioned activation | Activation is audited; bad compiles never unload the previous set |
| Verification engine | Independent cosign verification (manifest by digest, bundled roots), SBOM presence, SLSA trusted-builder check, scan-age evaluation | §5.8; results land in decision `evidence` |
| Publish-state cache | Digest → publish state pulled **directly from the Registry** (§5.7); Registry `policy_state` is the source of truth, Core the sole writer | §5.7; staleness bound 60 s; unknown ⇒ fail closed |
| Decision/audit writer | Write-ahead decision rows; hash chain; completion update | §4.1; least-privilege table grants + guarded completion UPDATE |
| Status controller | Post-admission writes: `agents.weftplane.io/decision-id` annotation + `PolicyCompliant`/`Verified` per design-operator.md §4.11 | NG1; condition-scoped SSA patches (exactly one writer per condition type) |
| Approval service | Create/list/decide approvals bound to decision + change digest | §5.6, §6.4 |
| Eval API | Advisory evaluate endpoint Core calls for publish/promotion pre-checks and Fleet pre-flight | §6.2/§6.6; never authoritative (§6.5) |
| Runtime-policy distributor | Compiles per-agent runtime policy for the Gateway | §5.9, §1 evaluation point 4 |

### 3.2 Deployment topology per T0–T3

The **enforcement point is the management cluster**; any workload-cluster Gate is defense-in-depth, never primary.

| Topology | Gate deployment | Mode shipped | Enforcement point | Audit store |
|---|---|---|---|---|
| **T0 — Local** (kind/k3d) | Single replica in `weftplane-system` | **Gate-lite** or **full** mode; disableable via `gate.enforced=false` (prints a security warning; standalone installs only) | Admission webhook on management-cluster CR writes | Embedded (in-process chained log flushed to the `gate` schema of the bundled Postgres) |
| **T1 — Single cluster** | 2 replicas, leader-elected controllers, both webhook replicas serving | **Full** | Admission webhook | Postgres `gate` schema (in-cluster Postgres) |
| **T2 — Mgmt + workload** | Full Gate in management cluster; **optional** restricted per-cluster Gate in workload clusters | Mgmt: full. Per-cluster: **defense-in-depth profile** (§6.6) | Management-cluster admission + Fleet pre-flight; workload webhook is defense-in-depth only | Mgmt: `gate` schema. Per-cluster: embedded store forwarded to the management chain (§11) |
| **T3 — Split data plane** | As T2; Gate scales with HPA on admission latency | Full | As T2 | `gate` schema on managed Postgres; per-cluster as T2 |

Mode definitions:

- **Gate-lite:** the admission webhook + baseline invariants (§5.2) + signature verification + the lite CEL rule set (require-signed, digest-pin, publish-state, scan-age) + decision records and audit chain. No Rego, no runtime distribution.
- **Full:** complete built-in CEL set, approvals, promotion/runtime evaluation points, audit anchoring/verification/retention, and HA ops machinery. Rego bundles and the per-cluster profile remain deferred (§11).
- **Defense-in-depth profile (T2/T3 workload clusters):** same webhook contract and VWC name; evaluates a **read-only compiled snapshot** of the management policy set distributed over the control stream; verification against bundled roots and the OCI mirror; decisions forwarded to the management chain. It can only *add* denies, never relax a management-cluster decision. This profile remains deferred to Fleet (§11).

A per-cluster Gate is optional in all T2/T3 installs (design-operator.md §9.4 books its cost); its absence never weakens the primary enforcement argument, which lives in the management cluster before desired state leaves it.

Current releases ship full mode: baseline invariants, CEL policy packs (including validated `severity` and hard/audit modes), approvals, runtime-policy distribution (§5.6, §5.9), audit anchoring/verification/retention, and HA ops machinery. Advisory Gate-lite operation remains available via `gate.enforced=false` for standalone installs only. Rego bundles, the per-cluster defense-in-depth profile, an air-gap Rekor mirror, approval delegation, and Console policy authoring remain intentionally deferred; each is tracked with its status in §11, and policy packs reject `type: rego` explicitly at compile time.

### 3.3 Input dependencies, staleness bounds, and the advisory pre-checks

Gate is a spoke that consumes both siblings synchronously at admission time. The Gate→Registry reads are a documented exception to hub-and-spoke ([design-platform.md §6.3](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md)): spokes never call each other for orchestration or mutations, but Gate performs read-only Registry metadata reads — resolve, verification status, pull-credentials — which are part of the Registry's record service surface. Publish state is **in** that set: Gate pulls it directly from the Registry (60 s cache, §5.7) — Core remaining its sole writer is a write-side fact and does not force a Core-served read (§5.7). The exception is recorded in the umbrella decision log ([design-platform.md](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md)):

| Input | Source | Contract | Staleness / availability bound | On unavailable |
|---|---|---|---|---|
| Identity mapping `(cluster, k8s principal) → principal \| deny` | Core internal API (ConnectRPC 9443, mTLS `sa/gate` → `sa/core`) | `iam.k8s_identity_mappings` (design-core.md) | Cache ≤ 60 s; explicit-deny rows always re-checked live | **Deny** (deny-by-default bridge) |
| Workspace quota snapshot | Core internal API | Core-served snapshot | Cache ≤ 60 s | **Deny** (quota-unavailable denies) |
| Artifact verification metadata, referral digests, visibility, pull-credentials | Registry records (`gate→registry:9443` allowlisted in design-registry.md §7.5; endpoints 4/11 name Gate as consumer; documented read exception, §3.3) | Registry record reads | Cache ≤ 60 s; verification is re-run by Gate itself (§5.8) | **Deny** naming the unevaluated rules |
| Publish state (`policy_state`) | Registry direct pull (same `gate→registry:9443` mTLS allowlisted channel; Registry is source of truth, Core the sole writer via the Registry admin endpoint — §5.7) | §5.7 | Cache ≤ 60 s | **Deny** (`gate.baseline.publish-committed`, §5.7) |
| OCI manifest/config/layers | OCI backend, digest-only | Content-addressed storage | n/a (content-addressed) | **Deny** if verification requires it and the pull fails |
| Fulcio/Rekor/keyring | Bundled roots (chart secret volume); network only in online mode | §5.8 | n/a | Offline mode: key/bundle paths only; keyless verification unavailable ⇒ rule unevaluated ⇒ deny |

**The two advisory pre-checks.** Core calls Gate's eval API twice per platform flow, and both calls are **advisory by contract**: the publish pre-check and the deploy pre-check (design-core.md §6.3/§6.4) exist for fast feedback and to avoid doomed writes. They never gate admission, never write conditions or annotations, and an allow from a pre-check satisfies nothing at admission ("if the policy set changed between pre-check and write, admission — not the pre-check — decides"). Gate enforces this structurally: eval-API results carry `eval_point: publish|promotion|deploy-precheck|fleet-preflight` and are recorded as advisory; only the webhook path plus the post-admission controller may write CR status. The webhook is the sole authoritative enforcement even for GitOps writers.

## 4. Data model

### 4.1 `gate` schema

Postgres schema `gate`, single writer = Gate (the policy/approval decision audit is assigned to Gate by the platform design). App-generated UUIDv7 PKs; `jsonb` payloads; `timestamptz`. The shipped store keeps flat tables (`gate.decisions`, `gate.approvals`, `gate.chain_state`, `gate.audit_anchors`) and performs retention as an explicit operator prune of the oldest decision/approval prefix, recording the chain boundary in `gate.chain_state` so the retained suffix stays verifiable (§4.2). Gate's shipped DB-role grant matrix is least-privilege: `CONNECT, CREATE` on the database; `USAGE, CREATE` on schema `gate`; `SELECT, INSERT, UPDATE, DELETE` on `gate.decisions` (append, outbox/completion updates, retention prune) and `gate.approvals` (create/decide/retention prune); `SELECT, INSERT, UPDATE` on `gate.chain_state`; `SELECT, INSERT` on `gate.audit_anchors`; and `USAGE, SELECT` on the schema's sequences. Fresh umbrella installs create schema `gate` owned by `wp_gate`, so Gate's startup DDL creates and owns these tables as `wp_gate`; least-privilege, external, or pre-provisioned databases require a manual admin step — apply the idempotent admin migration `migrations/001_gate_schema.sql` before upgrading Gate (the chart does not run migrations and Gate's startup DDL never grants itself database/schema privileges). The DDL below sketches the target column shape.

```sql
create table gate.decisions (                -- one row per evaluation (write-ahead: row before verdict)
  id uuid primary key,                       -- decision_id (uuidv7); returned by eval API + webhook,
                                             --   referenced by Core's events.audit_log.decision_id
  time timestamptz not null default now(),
  eval_point text not null check (eval_point in
    ('publish','promotion','deploy-admission','deploy-precheck','fleet-preflight','runtime-distribution')),
  advisory boolean not null default false,   -- pre-checks/fleet-preflight rows are advisory (never gate)
  decision text not null check (decision in ('allow','deny','require-approval')),
  would_decision text check (would_decision in ('allow','deny','require-approval')),
                                             -- set when policy mode=audit: recorded, not enforced
  rule_ids text[] not null default '{}',     -- matched rules; on deny: the deny ids (core problem+json ruleIds)
  policy_ids uuid[] not null default '{}',
  policy_set_hash bytea not null,            -- hash of the active compiled set (tamper evidence, §7.3)
  severity text check (severity in ('info','low','medium','high','critical')),
  request_id text not null,                  -- X-Request-Id; correlates the Core chain ↔ Gate chain
  subject_kind text, subject_ns text, subject_name text,
  artifact_digest text,                      -- annotations.weftplane.io/digest or descriptor digest
  workspace_id uuid,
  principal_id uuid,                         -- mapped platform principal; null = unmapped deny
  evidence jsonb not null,                   -- §5.8 snapshot: cosign status, scan age, sbom, publish state,
                                             --   referral check results, quota snapshot, input staleness
  reason text not null,                      -- policy-deny | fail-closed-inputs | fail-closed-error |
                                             --   approval-pending | approved | baseline
  prev_hash bytea not null,                  -- chain: entry_hash of previous row (genesis = zeros)
  entry_hash bytea not null,                 -- sha256(prev_hash || canonical(payload_cols)), RFC 8785
  outcome text check (outcome in ('pending','applied','void')),
                                             -- EXCLUDED from hash (completion pattern, design-core.md §4.2)
  completed_at timestamptz,                  -- EXCLUDED from hash
  void_reason text                           -- EXCLUDED from hash (e.g. approval superseded by new generation)
) partition by range (time);
create index on gate.decisions (time);
create index on gate.decisions (request_id);
create index on gate.decisions (artifact_digest);
create index on gate.decisions (workspace_id, time);

create table gate.approvals (                -- change binding + human-only approvers
  id uuid primary key,
  decision_id uuid not null references gate.decisions(id),
  change_digest bytea not null,              -- canonical-JSON sha256 of the snapshotted object
  subject_kind text not null, subject_ns text not null, subject_name text not null,
  requested_by uuid not null,                -- change author; cannot self-approve (platform-identity check)
  required_approvers jsonb not null,         -- [{type: user|group, id}] from the rule's approval spec
  status text not null default 'pending' check (status in ('pending','approved','denied','expired','void')),
  expires_at timestamptz not null,           -- timeout/auto-expire
  decided_by uuid,                           -- re-verified at approval time; human only
  decided_at timestamptz,
  note text,
  created_at timestamptz not null default now()
);
create index on gate.approvals (decision_id);
create index on gate.approvals (status, expires_at);

create table gate.policy_revisions (         -- activation ledger for the compiled set (§7.3)
  id uuid primary key,
  policy_refs jsonb not null,                -- [{kind, ns, name, resourceVersion}]
  cel_set_version text not null,             -- wp built-in set version active (§5.3)
  rego_digests text[] not null default '{}', -- activated bundle digests (cosign-verified)
  set_hash bytea not null,                   -- == gate.decisions.policy_set_hash for decisions under it
  activated_by uuid not null,
  activated_at timestamptz not null default now()
                                             -- append-only ledger: a set_hash is live iff it is
                                             --   the latest row's set_hash; deactivation appends a row
);

create table gate.audit_anchors (            -- nightly external anchor
  id uuid primary key,
  anchored_at timestamptz not null,
  head_id uuid not null,
  head_hash bytea not null,
  head_length bigint not null,
  sink text not null,                        -- sink URI (RFC 3161 TSA / write-once object store / transparency log)
  receipt jsonb                              -- TSA token / upload receipt, verified on read
);
```

The `policy_revisions` ledger is **append-only**: whether a `set_hash` is live is derived as *the latest row per `set_hash`* (by `activated_at`; deactivation appends a row), so activation/deactivation never requires an out-of-role write. The shipped tables' grant matrix is the §4.1 least-privilege set above.

### 4.2 Retention, anchoring, and single-writer discipline

- **Write-ahead ordering:** for admission, the decision row is committed **before** the verdict is returned; if the audit write fails, the verdict is **deny** (`reason=fail-closed-audit`) — audit-write failure blocks the audited action, fail closed. For the eval API, the row is written before the response for the same reason.
- **Chain:** `entry_hash = sha256(prev_hash ‖ canonical_json(time, eval_point, advisory, decision, rule_ids, policy_ids, policy_set_hash, severity, request_id, subject_*, artifact_digest, workspace_id, principal_id, evidence, reason))` (RFC 8785). `outcome`/`completed_at`/`void_reason` are excluded so the single guarded completion `UPDATE … WHERE outcome='pending'` cannot invalidate the chain. Inserts serialize on the chain head (`SELECT … FOR UPDATE`); admission volume is per-mutation (low), correctness absolute.
- **Two independent chains:** Core's `events.audit_log` and Gate's `gate.decisions` are separately anchored and separately verifiable, correlated by `request_id` and `decision_id`. Neither chain's compromise implies the other's integrity.
- **Anchoring:** the anchor job runs **nightly**, publishing `(head_hash, head_length)` to the operator-configured append-only sink with the receipt stored in `gate.audit_anchors`; a verifier job runs hourly (tail) and weekly (full scan), and `gate.audit_anchors` rows are verified on read. Anchor-job failure alerts (`io.weftplane.audit.verification_failed` class) and, after the freshness grace window past the anchor interval (default 2 h, capped at 24 h; matching the `gate_audit_chain_head_age > 26 h` alert's 24 h + 2 h shape), fails admission closed — fail-closed thereafter (audit availability is on the deploy critical path).
- **Retention:** `gate.decisions`/`gate.approvals` rows are retained 24 months by default (chart value), then pruned — verifiability survives via anchors (heads + lengths), the external sink, and the `gate.chain_state` prune boundary. Approvals are retained with their decisions (terminal approvals only; pending rows are never pruned). Retention requires an explicit operator action (`/weftplane-gate-retention --apply`) that is itself audited in Core's chain (an `io.weftplane.audit.retention_pruned` event), never a silent job.

### 4.3 CR status and annotation writes (post-admission controller)

The `agents.weftplane.io/decision-id` annotation and `PolicyCompliant`/`Verified` conditions are written **by Gate's controller, post-admission — never at admission** (a validating webhook cannot mutate). The controller watches `AgentRelease`, `AgentDefinition`, `MCPArtifact`, `AgentSkill`, `AgentPrompt` and applies **condition-scoped SSA patches with field manager `weftplane-gate`** (exactly one writer per condition type; Gate never touches `Ready`, `Placed`, or `SyncFailed`).

The applicability matrix is single-sourced in design-operator.md §4.11. Gate writes exactly these rows, no others:

| Condition | Kinds Gate writes | Values |
|---|---|---|
| `PolicyCompliant` | `AgentRelease`, `AgentDefinition`, `MCPArtifact` | `True` (reason `PolicyAllowed`), `False` (reason `PolicyDenied` — admission denied so the object never exists; recorded on the *decision*, not the CR — see below), `False` (reason `ApprovalPending`), `False` (reason `ApprovalExpired`), `False` (reason `InputUnavailable`) |
| `Verified` | `AgentRelease`, `MCPArtifact`, `AgentSkill`, `AgentPrompt` (AgentDefinition inherits via its release, design-operator.md §4.11) | `True` (reason `VerificationPassed`), `False` (reason `Unsigned`/`Untrusted`/`ScanStale`/`SbomMissing`/`ProvenanceInsufficient`) |

`Verified` on `AgentSkill`/`AgentPrompt` is post-admission evidence, not the signature-enforcement point: referred skill/prompt/mcp content is cosign-verified at admission of the *referencing* CR (`gate.baseline.referrals-verified`, §5.2/§5.8.6).

Condition *reason* vocabulary is owned by this contract (the table above); design-operator.md §4.11 references it — adding a reason is a contract-fixtures change.

Write mechanics:

1. On an **allow** (or `require-approval`) admission, the controller patches the stored CR: sets the `agents.weftplane.io/decision-id` annotation (main-resource patch) and the applicable conditions (status subresource patch), with `observedGeneration` set on every status write. AgentRelease status writes also carry the schema-required `revision` / `appliedFleetRevision` (design-operator.md §5.6 monotonic pair): the splice seeds them from the live `metadata.generation` and `0` when the Operator has not written them yet, and never overwrites values already present. p95 write SLA: ≤ 1 s after admission; retries on 409 with resourceVersion refetch; after 5 failed attempts the failure is an alert, never a silent skip. The main-resource annotation patch never re-enters admission: the webhook short-circuits Gate's own service account on the matched kinds (`reason=self-write`, §5.1).
2. On a **deny**, the CR was never persisted — nothing to patch; the decision row is the audit trace (Core's pre-check audit row carries the same `decision_id`).
3. On CR **UPDATE**, the new `metadata.generation` triggers re-evaluation (admission runs on UPDATE); the controller re-patches for the new generation, and a pending Approval whose `change_digest` no longer matches is `void` with `void_reason=superseded`. A delete of a finalized CR arrives as an UPDATE whose object carries `metadata.deletionTimestamp`: it is evaluated and recorded like any UPDATE, but no condition stamp is scheduled — the object is gone before an async status write could land.
4. If Gate's controller is down post-admission, CRs sit without conditions; the Operator's condition-wait simply does not render — degraded, never unsafe. `gate_condition_write_lag_seconds` measures the most recently landed condition stamp write (GET → status PUT, including bounded retries) and alerts above 5 s; it is stamp-write latency, not end-to-end decision-to-condition lag (an idle controller shows no fresh writes rather than a growing gauge).
5. `AgentPolicy.status` is also Gate-written (design-operator.md §4.6: "WRITTEN BY GATE"): Gate-defined conditions `PolicyActive` (`True` = compiled and enforcing; `False` with reasons `CompileError`/`RegoUnverified`) plus `observedGeneration`.

## 5. Interfaces and APIs

### 5.1 Webhook admission contract

The admission contract (also inventoried in design-operator.md §3.4; the Operator owns exactly one row there, Gate owns this one):

| Property | Value |
|---|---|
| Name | `weftplane-gate-policy.weftplane.io` |
| Type | `ValidatingWebhookConfiguration` |
| Owner annotation | `weftplane.io/webhook-owner: gate` (stamped by Gate's chart; design-core.md §7.9's enforcement-presence probe identifies Gate's webhook by this annotation) |
| Matching rules | `CREATE`/`UPDATE` on `agentreleases`, `agentdefinitions`, `mcpartifacts` — group `agents.weftplane.io` (design-operator.md §3.4). `DELETE` not matched. `AgentPolicy`/`AgentFleet`/`AgentSkill`/`AgentPrompt`/`AgentWorkflow` **not** matched (policy writes are RBAC-guarded and audited, not admission-gated — §5.2; skills/prompts verify post-admission). Skills/prompts stay out of the matching: referred skill/prompt/mcp *content* is nonetheless signature-enforced at admission of the **referencing** CR via `gate.baseline.referrals-verified` (§5.2/§5.8.6) — that admission, not post-admission `Verified`, is the enforcement point |
| `failurePolicy` | **`Fail`** — Gate unavailable ⇒ CR writes denied; Gate availability is on the deploy critical path (running workloads unaffected) |
| `sideEffects` | `NoneOnDryRun` (introduced in v1.0.4) — dry-run admissions are evaluated but Gate skips every write (decision row, approval bind, condition stamp, runtime-doc compile) when `request.dryRun` is true; declaring `None` while writing would let server-side dry runs mutate Gate state |
| `admissionReviewVersions` | `v1` |
| Timeout | 10 s — the sequential input fan-in (identity, namespace class, registry record, quota, verification, referrals) runs under ONE shared 8 s evaluation budget on top of the per-input 2 s budgets, so Gate returns its own fail-closed deny (with unevaluated rules named) before the apiserver's timeout |
| Request bound | `POST /admission` bodies are capped at 4 MiB (`http.MaxBytesReader`) on both the 9443 and 9444 listeners; an oversized review is denied fail-closed with `allowed: false`, `status.code: 413`, HTTP 200 (matching the undecodable-review convention) and is never evaluated |
| `namespaceSelector` | none — Gate must see every `wp-*` namespace; Gate's own namespace is **not** excluded (unlike the Operator's self-exclusion), because Gate must not fail open on its own namespace; install ordering (§9) prevents self-lockout |
| Serving cert | Dedicated webhook HTTPS listener (default port 9444, TLS without client certs; timeouts `ReadHeaderTimeout` 5s, `ReadTimeout` 30s, `WriteTimeout` 30s, `IdleTimeout` 60s) with a chart-managed CA + leaf for the Service DNS names. The cert is auto-created if the Secret is absent, reused via cluster `lookup` when present, and is **not auto-renewed** (`certValidityDays` 825 / `caValidityDays` 3650); manual rotation is deleting the Secret plus `helm upgrade` (new pair + VWC `caBundle` in the same apply; the pod-template `checksum/webhook-cert` annotation rolls the pods). The 9443 mTLS surface keeps its platform-signed serving cert (`tls.secretName`) unchanged. When the dedicated webhook TLS is active, cert-less `POST /admission` on 9443 is refused (401); verified mTLS peers keep the 9443 path and `/healthz` is unaffected. With `WEFTPLANE_GATE_WEBHOOK_TLS_CERT/KEY` unset, the legacy cert-less 9443 admission behaviour is preserved. On a fresh install the checksum annotation render and the resource render mint separate random pairs (lookup is empty), so the first later `helm upgrade` performs one rolling restart to align the annotation with the stored Secret; manual rotation flips the VWC `caBundle` to the new CA in the same apply while old pods still present the old cert, so with `failurePolicy: Fail` matched writes are denied until the rollout completes |
| Install ordering | The chart creates the VWC as a **regular resource** alongside the Deployment (the 1.0.1 readiness-gated post-install hook Job failed on shell-less images and path-less VWCs). With `failurePolicy: Fail` every matched write is denied from the moment the VWC exists — including while the Service has no endpoints — so a fresh install writes no matched CRs before Gate is Ready. Rolling an existing 9443-only release onto the dedicated 9444 listener updates the VWC/Service atomically with the apply, but old pods do not listen on 9444 yet: with `failurePolicy: Fail`, matched writes fail closed for the rollout window until new pods serve 9444 — plan the cutover and verify 9444 is served before resuming matched writes |

Response shapes:

- **Allow:** `{"allowed": true}` — plus `status.metadata.annotations` is *not* used (no mutation path exists); the decision-id reaches the CR via the controller (§4.3).
- **Deny (policy):** `allowed: false`, `status.code: 422`, `status.reason: "Forbidden"` semantics with a problem+json body in `status.message` form: `"denied by policy: gate.signing.require-cosign; gate.sbom.required"` — the failing **rule IDs** (matching Core's `ruleIds` extension member convention, design-core.md §5.1).
- **Deny (fail-closed):** `allowed: false`, message naming **unevaluated rules and the unavailable input**, e.g. `"policy could not be evaluated: registry verification metadata unavailable (degraded); unevaluated rules: gate.signing.require-cosign, gate.scan.max-age"`. A deny with unnamed rules is a contract violation — every deny carries at least one rule ID or explicit input-unavailability cause.
- **Deny (oversized / undecodable):** `allowed: false`, HTTP 200 with `status.code: 413` for a body over the 4 MiB cap (`"admission request body exceeds 4 MiB limit"`) and `status.code: 400` for an undecodable review; neither reaches evaluation.

**Self-write short-circuit:** the admission handler short-circuits — allow, with a `reason=self-write` advisory decision row or no row — requests whose `userInfo` is Gate's own service account on the three matched kinds. Gate's post-admission decision-id annotation patch (§4.3) is a main-resource UPDATE and would otherwise re-trigger this webhook on every status write — audit-chain noise, latency against the 8 s budget, and, during an input outage, a re-evaluation that could deny Gate's own condition write. RBAC (§7.1) confines that SA to condition/annotation patches, so the skip is safe.

Independence rule (design-operator.md §3.4 rule 3): Gate's webhook must not depend on Operator-side defaulting, and the Operator's must not depend on Gate's verdict — the two configurations may arrive in any order and must remain independently correct.

### 5.2 Policy model: packs, scopes, severity, mode, precedence, baseline

Policies are `AgentPolicy` CRs (storage schema: design-operator.md §4.6; **semantics are defined here**). A **pack** is the authoring unit: one `AgentPolicy` CR carrying a coherent set of rules under a shared `spec.scope` — e.g. the shipped `platform-baseline` pack or a workspace's `acme-deploy-guard` pack. Rules inherit the pack's scope and enforcement mode; rule IDs are globally unique, reverse-DNS dotted (`gate.signing.require-cosign`).

**Scope** (four levels, mirroring the platform RoleBinding scopes; specificity never creates override semantics):

| Scope | How expressed | Writable by |
|---|---|---|
| `platform` | `AgentPolicy` in the Gate control namespace annotated `weftplane.io/policy-scope: platform` | Platform admin only (Core RBAC; every change audited) |
| `workspace` | `spec.scope.workspaces: [acme]` (empty = all — platform-scope packs only, see activation-time validation below) | Workspace admin |
| `project` | `spec.scope.selector` + namespace constraint (CR must live in the project's namespace, `wp-{ws}-{proj}-{hash8}`) | Workspace/project admin |
| `resource` | `spec.scope.selector` matching labels on the target CR (e.g. `weftplane.io/workspace: acme`) | Workspace admin |

**Activation-time scope validation:** for non-platform packs, `spec.scope.workspaces` must be a **singleton equal to the workspace owning the CR's namespace** (derived from the `wp-*` namespace mapping); `empty`/`all` is platform-scope-only. Violations are a compile error (`reason=ScopeEscalation`) and are audited.

`spec.scope.kinds` selects evaluation points: `publish | promotion | deploy | runtime` (design-operator.md §4.6). Deploy admission evaluates only rules whose pack targets `deploy`; publish-only rules are **never re-evaluated at admission** (the publish-pending marker carries their effect, §5.7).

**Severity** is a per-rule field (`severity: info|low|medium|high|critical`, default `medium`) — reporting and audit vocabulary, never decision semantics (a `low` deny still denies). It is an additive schema field on `AgentPolicy` rules; tracked in §11.

**Mode** is the pack's `spec.enforcement.mode` (design-operator.md §4.6): `hard` = enforcing; `audit` = the pack's decisions are recorded with `would_decision` and **never gate admission** — audit mode is for shadow-rolling new packs. A pack in audit mode cannot be satisfied into enforcement by rule count; flipping to `hard` is a new activation (audited).

**Precedence and the combinator (binding):** all matching rules across all scopes are evaluated; results combine in this fixed order:

1. any **deny** ⇒ deny (a deny at any scope overrides any allow at any scope — flat);
2. else any **require-approval** ⇒ require-approval (holding beats allowing);
3. else any **allow** ⇒ allow;
4. else (no policy matched the mutating action) ⇒ **deny** (platform-wide deny-by-default — enforced as the non-disableable `gate.baseline.default-deny`; this else-branch is the backstop, not the mechanism).

Audit-mode rules are evaluated but only contribute `would_decision` evidence. Platform-scope packs cannot be disabled or shadowed by lower scopes (administration constraint: lower scopes can add rules, never subtract).

**Baseline invariants (non-disableable, enforced in every mode).** Enforced as built-in rule IDs evaluated before any pack, reported as deny causes:

| Rule ID | Check | Trace |
|---|---|---|
| `gate.baseline.digest-pinned` | `annotations.weftplane.io/digest` present and equal to the spec digest on every artifact-bearing CR | §5.1 rule 1, design-operator.md §4.2 |
| `gate.baseline.publish-committed` | publish-state of the digest is `committed` (§5.7) | §5.7 |
| `gate.baseline.not-tombstoned` | digest not tombstoned in the Registry catalog | §5.1 rule 2 |
| `gate.baseline.deploy-visible` | caller's workspace may deploy the artifact: own ∪ share-grant `deploy` ∪ curation `verified`/`featured` (mirrors design-registry.md §6.3 visibility) | design-registry.md §6.3 |
| `gate.baseline.quota-within` | workspace quota snapshot within bounds, fail-closed on staleness | §3.3 |
| `gate.baseline.referrals-verified` | every internal referral (`skill`, `prompt`, `mcp`) on an artifact-bearing CR passes Gate-local cosign verification at admission (§5.8.6 machinery, cached by digest + roots-version); unevaluated ⇒ deny naming the referral; `sha256:external` tool referrals exempt (no content) | §5.8.6 |
| `gate.baseline.identity-mapped` | admission identity resolves via the Core mapping; unmapped ⇒ deny | §3.3 |
| `gate.baseline.default-deny` | no matching policy for the mutating action ⇒ deny | §5.2 |

Being baseline, `identity-mapped` and `default-deny` cannot be satisfied away by packs (activation-time scope validation blocks cross-workspace pack scopes); workspace admins retain the *intended* power to allow within their own workspace via explicit allow rules, subject to platform-scope denies. Baseline denies cite `gate.baseline.*` + the input-unavailability cause when applicable. Everything else (signatures, SBOM, SLSA, scans, licenses, image allowlists, budgets, name/referral policies) is pack-authored — the shipped `platform-baseline` pack plus the lite CEL set (§5.3) form the default floor.

**Namespace-class dimension — sandbox context (OQ-studio-10, design-studio.md §5.3/§10).** Admission requests landing in namespaces that carry the operator's `weftplane.io/sandbox: "true"` label evaluate under a **sandbox context**: the §5.2 combinator skips exactly one dimension — **no approval requirement is injected** (a fired require-approval rule contributes an allow; no approval is bound, no park is stamped) — because the workload is ephemeral and non-production (Studio sandbox materialization). Every other rule class applies unchanged: the baseline invariants (digest-pinned, publish-committed, not-tombstoned, deploy-visible, quota-within, referrals-verified, identity-mapped) are enforced, pack `deny` rules and unevaluated rules deny, and the `default-deny` backstop stands. Audit-mode `would_decision` keeps the raw rule action, so a sandbox row still names the approval a production deploy of the same material would require. The class is **operator-controlled**: it resolves from the live `Namespace` object (the label the Operator's controller stamps on the SandboxRun-provisioned namespaces, design-studio.md §5.1) — never from the request object, so a workload-side label cannot induce the skip. Resolution is fail-closed: an unconfigured, unreachable, or unresolved namespace context is non-sandbox, and the approval flow applies untouched. Studio grants no exemptions it does not own — the dimension is read-only classification, not a policy bypass; no other rule is exemptible through it. Sourced with `GATE_NAMESPACE_CLASS=on` (chart `namespaceClass.enabled`; RBAC §7.1). Evaluated decision rows stamp `namespaceClass: "sandbox"` in evidence for post-hoc attribution; all other rows are byte-identical to the prior shape. Sandbox-context allows do not participate in the §5.9 compile-at-allow pin claim — no claim, no compiled runtime document, no distribution row, and the boot re-derivation excludes their decision rows — so an ephemeral sandbox workload can never mark a production release's pin ambiguous (F-1 disposition, ratified 2026-11-30).

### 5.3 Policy rule DSL — CEL built-ins (versioned set)

CEL is the primary expression language. The built-in set is **versioned** (`wp` context, set version `gate.weftplane.io/v1`); it is a fixed, documented set — anything beyond it is Rego's job, not new CEL libraries. The typed evaluation context is assembled per request (fields below anchor to the real schemas in Core/Operator/Registry):

```json
{
  "request": {                                // trimmed admission.k8s.io/v1 AdmissionRequest
    "operation": "CREATE",
    "kind": "AgentRelease",
    "namespace": "ai-agents",
    "name": "sre-assistant-prod",
    "userInfo": { "username": "system:serviceaccount:ci:deployer" },
    "object": { }                             // the full CR
  },
  "identity": {                               // resolved via the Core identity mapping
    "principal": "0192…",                     // null when unmapped (⇒ baseline deny)
    "workspace": "acme",
    "roles": ["deployer"],
    "mapped": true
  },
  "artifact": {                               // resolved from Registry records by the CR's digest pin
    "type": "agent", "name": "sre-assistant", "version": "1.2.0",
    "digest": "sha256:…",
    "workspace": "acme",                      // publishing workspace
    "curation": "verified",
    "publishState": "committed",              // ← direct from the Registry (§5.7); policy_state is the source column; committed | policy-pending
    "tombstoned": false,
    "visibleForDeploy": true,                 // own ∪ grant deploy ∪ verified/featured
    "cosignStatus": "verified",               // Registry-recorded fact (sk.verifications.cosign_status)
    "sbomDigest": "sha256:…",
    "provenanceDigest": "sha256:…", "slsaLevel": 3,
    "provenanceStatus": "verified",           // verified | untrusted | invalid | absent (Registry DSSE-envelope check; allowlist match is Gate's)
    "scan": { "critical": 0, "high": 2, "scannedAt": "2026-11-10T00:00:00Z" },   // ← sk.verifications.scan_summary (counts + scanned_at; current = latest row)
    "referrals": [ { "kind": "mcp", "name": "github-tools", "resolvedDigest": "sha256:…" } ]
  },
  "quota": { "maxReleases": 100, "releasesUsed": 42, "staleSeconds": 12 },
  "now": "2026-11-16T12:00:00Z"
}
```

**Registry fact-name binding:** every context field that mirrors a Registry-recorded fact names its source column verbatim — `cosignStatus` ← `cosign_status`, `scan.scannedAt` ← `scan_summary.scanned_at`, `publishState` ← `policy_state` — so any rule is auditable line-by-line against Registry's schema. On any disagreement, Registry's column name wins and the compiler aliases it into the context.

**Built-in functions (set `gate.weftplane.io/v1`):**

| Built-in | Returns | Anchors / purpose |
|---|---|---|
| `wp.digestPinned()` | `bool` | spec digest present, `sha256:` format, and equal to the `annotations.weftplane.io/digest` pin (defense-in-depth over design-operator.md §4.2 CEL) |
| `wp.publishCommitted()` | `bool` | `artifact.publishState == "committed"` — the publish-committed admission check (§5.7) |
| `wp.deployVisible()` | `bool` | `artifact.visibleForDeploy` — deploy visibility (own ∪ grant `deploy` ∪ `verified`/`featured`) |
| `wp.signatureVerified()` | `bool` | Gate's **own** cosign verification passed (§5.8); Registry `cosignStatus` is recorded in evidence, never authoritative |
| `wp.sbomPresent()` | `bool` | `artifact.sbomDigest != ""` (required for `agent`/`mcp`) |
| `wp.slsaAtLeast(level)` | `bool` | provenance verified against the trusted-builder allowlist, minimum SLSA level |
| `wp.scanFresh(maxAge)` | `bool` | `now - artifact.scan.scannedAt <= maxAge` (duration string, e.g. `"168h"`; default 7 d) |
| `wp.vulnsBelow(severity, max)` | `bool` | `artifact.scan[severity] <= max`, severity ∈ `critical|high` |
| `wp.referralsPinned()` | `bool` | every internal referral's recorded `resolvedDigest` matches the referenced bundle/definition digests (deploy-time re-validation, fail closed on mismatch) |
| `wp.imageAllowlisted(prefixes)` | `bool` | `MCPArtifact.spec.source.image.repository` / descriptor `container.image` matches an allowlist prefix **and** is digest-pinned |
| `wp.declaredBudgetWithin(maxTokens)` | `bool` | declared token budget (AgentDefinition `modelProfile.parameters["maxTokens"]`, release `values`) ≤ cap; workspace default budget applies when absent |
| `wp.quotaWithin(kind)` | `bool` | `quota.staleSeconds <= 60 && used < max` for the named quota |
| `wp.channel()` | `string` | `agents.weftplane.io/channel` lineage annotation (informational; never re-resolved) |
| `wp.inWorkspaces(list)` | `bool` | scope helper: `identity.workspace` ∈ list (or the target CR's `weftplane.io/workspace` label) |
| `wp.licenseIn(spdxIds)` | `bool` | artifact descriptor `license` ∈ list (publish-point rule; Registry descriptor field) |

Semantics and safety:

- **Unknown built-in ⇒ compile error** for the pack (never silently `false`); **evaluation error or timeout ⇒ that rule is unevaluated ⇒ deny** naming it (fail-closed).
- CEL runs sandboxed: no IO, no untyped `dyn` escapes into the context, expression length ≤ 4 KiB and cost-budgeted (compile-time cost model) — policy authors cannot turn rules into loaders or DoS levers (§7.3).
- Rules may read `request.object` but never secrets: secret-shaped keys are absent by schema (schemas are `secretKeyRef`-only), and Gate adds defense-in-depth rejection of non-ref values in secret-bearing fields (§7.3).
- Pack authors **must not unconditionally require `wp.signatureVerified()` on AgentDefinitions**: a pinless-inline definition (the sanctioned §5.2 exemption) has no spec digest, so Gate-local verification cannot run — a signature requirement there is an unevaluated rule ⇒ deny. Scope signature requirements to artifact-bearing kinds (AgentRelease, MCPArtifact).

**Shipped built-ins:** `wp.digestPinned`, `wp.publishCommitted`, `wp.deployVisible`, `wp.signatureVerified`, `wp.scanFresh`, `wp.vulnsBelow`, `wp.sbomPresent`, `wp.quotaWithin`. The remaining built-ins above are specified and land as the set grows.

Example pack (workspace-scope, deploy point):

```yaml
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentPolicy
metadata: { name: acme-deploy-guard, namespace: wp-acme-eng }
spec:
  scope:
    workspaces: [acme]
    kinds: [deploy]
    selector: {}
  rules:
    - id: gate.signing.require-cosign
      type: cel
      cel: { expression: "wp.signatureVerified()" }
      action: deny
      severity: critical
      message: "Artifact must be cosign-verified before deploy"
    - id: gate.sbom.required
      type: cel
      cel: { expression: "wp.sbomPresent()" }
      action: deny
      severity: high
      message: "SPDX 2.3 SBOM attestation required for agent/mcp deploys"
    - id: gate.scan.fresh-no-critical
      type: cel
      cel: { expression: "wp.scanFresh('168h') && wp.vulnsBelow('critical', 0)" }
      action: deny
      severity: high
      message: "Scan older than 7 days or critical CVEs present"
  enforcement: { mode: hard }
```

### 5.4 OPA/Rego bundles (escape hatch)

Rego is the escape hatch for anything the built-in set cannot express. Rules of `type: rego` reference an **OCI-stored OPA bundle**, digest-pinned:

```yaml
    - id: acme.custom.data-residency
      type: rego
      rego: { bundleRef: { repository: ghcr.io/acme/policies/residency, digest: "sha256:…" } }
      action: deny
      severity: high
      message: "Model provider not permitted for data-residency=eu"
```

Semantics:

- **Verification before activation (binding):** bundles are cosign-verified against the platform-managed trust root before activation; **unsigned or unverifiable bundles are rejected, and the rejection is audited** (`gate.policy_revisions` row + Core-chain event). Verification re-runs on digest change only — the digest pin makes bundles immutable inputs. design-operator.md §4.6 digest-pins `bundleRef`; Gate's loader verifies the signature **at load** against that same pin (division: Operator pins, Gate verifies) — a changed digest re-triggers verification.
- Bundles are loaded into an embedded OPA (in-process, no sidecar). The bundle receives the **same typed context document** as CEL (§5.3); it must return the same decision vocabulary: `{decision: "allow"|"deny"|"require-approval", ruleId, message}` per rule.
- **Fail-closed contract holds for Rego:** bundle eval error, timeout (100 ms per rule), or missing result ⇒ the rule is unevaluated ⇒ deny with the rule named. A bundle cannot broaden a decision: its `allow` participates in the §5.2 combinator like any other rule.
- Bundle size ≤ 10 MiB; Wasm/IO-capable built-ins are disabled; the OPA version is pinned per Gate release and recorded in `policy_revisions`.
- Authoring UX is Console territory (§2.2); authors write bundles by hand and pin digests in `AgentPolicy` via CLI.

### 5.5 Decision records and audit schema

The decision record is §4.1's `gate.decisions` row; its canonical projection is the decision object shared with Core's audit and the Console:

```json
{
  "decisionId": "0192…",
  "time": "2026-11-16T12:00:00Z",
  "evalPoint": "deploy-admission",
  "advisory": false,
  "decision": "deny",
  "ruleIds": ["gate.signing.require-cosign"],
  "policySetHash": "sha256:…",
  "severity": "critical",
  "requestId": "req_01HV8…",
  "subject": { "kind": "AgentRelease", "namespace": "ai-agents", "name": "sre-assistant-prod" },
  "artifactDigest": "sha256:…",
  "workspace": "acme",
  "principal": "0192…",
  "evidence": {
    "cosign": { "source": "gate-local", "status": "untrusted", "checkedAt": "…" },
    "registryCosignStatus": "verified",
    "scanAgeHours": 9,
    "publishState": "committed",
    "referralCheck": "pass",
    "inputStaleness": { "registryMetadataSeconds": 4, "quotaSeconds": 12 }
  },
  "reason": "policy-deny",
  "entryHash": "sha256:…", "prevHash": "sha256:…"
}
```

Audit schema rules:

- **Write-ahead:** row committed before verdict; audit-write failure ⇒ deny (`reason=fail-closed-audit`).
- **Hash chain** per §4.2; completion columns excluded from the hash.
- **Correlation:** `request_id` joins Gate's chain to Core's `events.audit_log` (which stores `decision_id` for both pre-check and webhook decisions — design-core.md §4.2); the two chains are independently anchored.
- **Read path:** auditors read decisions via Core-proxied endpoints (`GET /v1/audit` class, role `auditor`/`admin`) — Gate exposes no public REST; its ConnectRPC surface serves Core and the Gateway. Chain verification (`/v1/audit/verify` equivalent for the Gate chain) is exposed to Core and rendered for the `auditor` role.
- **Minimum event set:** Gate guarantees audit coverage for: every decision (allow/deny/require-approval, both advisory and enforcing), approval requests/grants/denials/expiries/voids, policy activations (`policy_revisions`), and runtime-policy distributions. Policy CR *changes* themselves are audited by Core (IAM/CR-write class) — the guaranteed set is partitioned across the two chains, never shrunk.

### 5.6 Approval workflow API

The approval workflow API + audit event schema are produced by Gate, consumed by **Core only** (Core proxies `POST /v1/approvals/{id}/decision`, `GET /v1/approvals` — design-core.md §5.2; Console/CLI reach it through Core). ConnectRPC on 9443, mTLS, `sa/gate` identity; Core asserts the human principal and Gate **re-verifies it**.

Operations:

| RPC | Purpose | Notes |
|---|---|---|
| `ListApprovals` | Inbox for Console/CLI | Filter: status, workspace, subject; paginated |
| `GetApproval` | Detail incl. bound decision + change digest + snapshotted object | Snapshots never contain secret values |
| `DecideApproval` | `approve` \| `deny` with note | Binding checks (below); re-verifies the principal is a human with `approver`/`admin` role (service accounts can never decide) and is **not** the change author (`requested_by`, platform-identity check) |
| `ExpireApprovals` | Internal sweeper | Auto-expiry at `expires_at`; sets `status=expired`, decision `outcome='applied'` with `reason=ApprovalExpired` (outcome is the completion column: pending/applied/void — never the decision enum), emits audit |

Binding invariants (enforced, not advisory):

1. An Approval binds **one `decision_id`** and the **snapshotted change digest** (`change_digest` = canonical-JSON sha256 of the object as evaluated). If the CR's generation has moved or the object no longer hashes to `change_digest`, `DecideApproval` refuses with `superseded` — the writer re-triggers evaluation by re-applying.
2. The change author cannot satisfy their own approval.
3. Approvals **expire on timeout** (rule-specified, bounded 1 h–7 d, default 24 h); expiry is a deny, never a silent pass.
4. The approving identity is re-verified at approval time (token validity + role + human check), not at request time.
5. Every transition is an audited event in the Gate chain and emits `io.weftplane.approval.requested` / `io.weftplane.approval.decided` CloudEvents (design-core.md §5.6 catalog); expiry emits an `approval.expired` audit row (extension of the §5.5 minimum set).

Group semantics: `required_approvers` may name users or groups; group expansion happens **at decide time** against Core IAM (membership at that moment), and one satisfying member is sufficient unless the rule declares `approvalsRequired: N` (quorum counted from distinct principals). Delegation (granting someone else your approval right) is **not supported in v1.0** — use groups (§11).

### 5.7 Publish-state view

The residual window this closes: *a GitOps-written `AgentRelease` for a policy-pending artifact would otherwise pass Gate admission because Gate evaluates deploy policies only; publish-only rules are never re-evaluated at admission.* Gate therefore consults the artifact's **publish state** at admission and denies anything not `committed`.

**Mechanism — direct Registry pull (§3.3).**

- **Storage and writer:** Registry stores the flag as `artifact_versions.policy_state ∈ {'clear','pending'}`; **only Core's service identity may write it**, via the Registry admin endpoint. Gate never writes publish state.
- **Gate's consumption path:** a **direct Registry pull** under the documented read exception (§3.3): per-digest `policy_state` reads over the allowlisted `gate→registry:9443` mTLS channel (design-registry.md §7.5), in-memory cached by digest with a 60 s TTL. Reads are not writes — Core remaining the sole `policy_state` writer is unaffected; the path reuses the already-sanctioned Gate→Registry read channel rather than adding a new Core endpoint.
- **Why not Core-served:** publish state is Registry metadata like verification status — the §3.3 exception and design-registry.md §7.5's allowlist already cover the path, and a Core-served hop would add a new Core snapshot endpoint (and an extra hop) without adding a trust property. Gate's *other* metadata reads (resolve, verification status, pull-credentials) are direct Registry reads under the same exception (§3.3).
- **View contract** (what Gate requires from the Registry view, per digest): `digest → { publishState: committed | policy-pending, policyState: clear | pending, tombstoned, workspace, curation, visibleForDeploy }` — `policy_state` maps 1:1 (`clear → committed`, `pending → policy-pending`).
- **Cache:** in-memory, keyed by digest, TTL 60 s (aligned with the quota staleness bound); negative caching (unknown digest) TTL 10 s; every admission evaluates against cached state and records `inputStaleness.publishStateSeconds` in evidence. A `policy.decided`/`artifact.published` CloudEvent from Core (design-core.md §5.6) triggers opportunistic refresh.
- **Freshness bound:** decisions may rely on publish state at most **60 s** old. If the Registry is unreachable **and** the cache is older than 60 s, the digest's publish state is *unknown*.
- **Fail-closed on unknown digests:** an `AgentRelease` whose digest is unknown to the view (never published, not yet visible, snapshot unavailable past staleness) is **denied** with `ruleIds: [gate.baseline.publish-committed]` and the input-unavailability cause — deny-by-default; there is no "optimistically allow unpublished digests" path. **Registry unavailable ⇒ deny**.
- **Effect:** a GitOps-written `AgentRelease` for a policy-pending artifact is denied at admission (`422 policy-pending` problem type, mirroring design-core.md §6.4's refusal at the pre-check step) until the publish decision exists. `gate.baseline.publish-committed` is fed by this view; tombstone and visibility checks run against the Registry view (§3.3) under the same fail-closed bounds — together closing the publish-only-rule window completely.

The per-cluster defense-in-depth profile (§6.6) carries the same view, refreshed from the management snapshot over the control stream (§11); if it is not fresh, it denies.

### 5.8 Verification integration: cosign, scans, SBOM, SLSA

Gate's verification is **independent and authoritative** (Gate verifies at deploy rather than trusting Registry metadata); Registry metadata is corroborating evidence recorded alongside.

1. **Cosign at admission.** Gate pulls the artifact's OCI manifest **by digest** (config media type must be `application/vnd.weftplane.<type>.v1+json` — anything else is a baseline deny), fetches the signature (bundle attachment, else Rekor lookup), and verifies: certificate chain to the bundled Fulcio root, SAN/identity allowlist when the pack requires it, Rekor inclusion proof, and signed-payload-digest == manifest digest. Offline/air-gapped: bundle-path and key-path verification only. Result is computed fresh per decision (LRU-cached by `(digest, roots-version)` for 5 min) and recorded in `evidence.cosign`.
2. **Registry metadata as evidence.** Registry's `cosign_status` (design-registry.md §4.3) is recorded (`evidence.registryCosignStatus`) for correlation; a divergence between Gate-local verification and Registry's record is itself logged (possible registry-poisoning signal, §7.3) but Gate-local wins.
3. **Scan freshness.** Scan results come from the Registry's Trivy hook (`sk.verifications.scan_summary`: counts + `scanned_at`; Registry retains scan history append-only — current row = latest). Policies bound result age (`wp.scanFresh('168h')`, default 7 d). "Not yet scanned" is **unevaluated ⇒ deny** unless the pack explicitly allows `unscanned` (an explicit, auditable opt-in). All rescans are **Registry-owned**: curation `verified`/`featured` promotion gates on a scan younger than the policy max age (default 7 d) and triggers the rescan; a nightly budgeted sweep refreshes stale results. Gate never runs scanners and never requests rescans.
4. **SBOM.** SPDX 2.3 SBOM attestation required for `agent`/`mcp` deploys when the pack requires it (`wp.sbomPresent()`); presence is checked via the Registry record plus Gate's own manifest/attestation check. Policy-waivable — but the waiver lives in a pack rule, not an implicit default.
5. **SLSA provenance.** Registry verifies the DSSE envelope only; the **builder-allowlist decision is Gate's policy**. When a pack requires a minimum level, `wp.slsaAtLeast(n)` evaluates the Registry-recorded provenance result — `verified | untrusted | invalid | absent` (typed context `artifact.provenanceStatus`) — against the pack's trusted-builder allowlist and minimum level. `untrusted`/`invalid`/`absent` ⇒ unevaluated ⇒ deny unless the pack explicitly handles the state (an explicit, auditable opt-in).
6. **Referral re-validation.** At deploy, Gate compares the bundle's referral digests (and `AgentDefinition`/`MCPArtifact` cross-references) against the Registry-recorded resolved digests (`sk.referrals.resolved_digest`): any mismatch ⇒ deny (`wp.referralsPinned()`); name resolution is `(workspace, name, version)`-scoped — a same-named artifact from another workspace never satisfies a referral (name ownership itself is Registry's, resolved in design-registry.md §4.2 `UNIQUE (workspace_id, type, name)` — Gate consults, Registry owns).

   **Referral signatures (`gate.baseline.referrals-verified`).** Digest-pinning alone does not authenticate referred *content*: every internal referral (`skill`, `prompt`, `mcp`) on an artifact-bearing CR is additionally cosign-verified by Gate at admission of the referencing CR, reusing §5.8.1's machinery (LRU-cached by `(digest, roots-version)`); unsigned or unevaluated ⇒ deny naming the referral. Tool referrals pinned `sha256:external` are exempt — no content to verify. Post-admission `Verified` on `AgentSkill`/`AgentPrompt` (§4.3) is evidence, not enforcement.

### 5.9 Runtime policy distribution (Gateway)

The platform's fourth evaluation point assigns **enforcement** to the Gateway; Gate's job is *compilation and distribution*. On admission of an `AgentRelease`/`AgentDefinition` (and on policy activation), Gate compiles the resolved per-agent runtime policy document:

```json
{
  "schema": "wfpolicy/v1",
  "releaseRef": { "namespace": "ai-agents", "name": "sre-assistant-prod", "digest": "sha256:…" },
  "modelAllowlist": ["claude-sonnet-5-5", "claude-opus-5-5"],
  "dataResidency": { "providers": ["anthropic"], "regions": ["eu"] },
  "tokenBudget": { "perRunMax": 200000, "source": "workspace-default" },
  "mcpEgress": { "allowlist": ["github-mcp.ai-agents.svc:8080"], "default": "deny" },
  "a2a": { "maxHops": 2 },
  "fallbackPolicy": "constrained",
  "decisionId": "0192…", "policySetHash": "sha256:…"
}
```

- **Consumers:** the Gateway pulls this via Gate's internal API — pull-only; the contract shape is co-owned with `design-gateway.md`. **Versioning:** the document carries `"schema": "wfpolicy/v1"`; v1 is additive-only (routing/`modelProfile` hints, `telemetry.bodyCapture`, `leaseAudiences` — field shapes owned by design-gateway.md); unknown fields are a compile error.
- **Fail-closed defaults baked in:** `mcpEgress.default: deny`; agents without a resolvable budget policy get the **workspace default budget, never unlimited**; `fallbackPolicy: constrained` so fallback routing is eligible only inside the allowlist/residency constraints.
- **Distribution failure:** if the Gateway cannot confirm the policy document (or it is stale beyond 30 s, mirroring the budget-staleness bound), the Gateway fails closed for that agent — Gate's distribution is advisory-fast but the fail-closed semantics live at enforcement time.
- Every distribution is an audited `runtime-distribution` decision row (§5.5 minimum set extension).

## 6. Key flows

### 6.1 Deploy-time admission

```
Writer(Core/CLI/GitOps/kubectl)   apiserver            Gate webhook                 inputs
   │ CREATE/UPDATE AgentRelease      │                     │                          │
   ├────────────────────────────────▶│ VWC weftplane-gate-policy.weftplane.io        │
   │                                 ├─AdmissionReview────▶│ 1 resolve identity (Core map, cached ≤60 s)
   │                                 │                     │ 2 fan-in inputs ∥ (Registry verify-metadata,
   │                                 │                     │    Registry publish-state (C2 pull), quota snapshot, OCI manifest by digest)
   │                                 │                     │ 3 evaluate baseline ∪ packs (CEL/Rego, §5.2)
   │                                 │                     │ 4 write-ahead decision row (gate.decisions)
   │                                 │◀─ allow | deny ─────┤ 5 respond (deny names ruleIds / unevaluated rules)
   │                                 │                     │
   │                                 │ watch ──────────────┐ (Gate controller, post-admission)
   │                                 │   patch decision-id annotation + PolicyCompliant/Verified (§4.3)
   │                                 │   Operator condition-wait → render only when PolicyCompliant=True
```

Steps: (1) unmapped principal ⇒ **deny** (`gate.baseline.identity-mapped`). (2) Input fan-in runs sequentially under per-input 2 s budgets capped by one shared 8 s evaluation budget; an input that misses its budget or exceeds the 60 s staleness bound marks its dependent rules unevaluated. (3) Combinator per §5.2. (4) Write-ahead — audit-write failure ⇒ deny (`fail-closed-audit`). (5) Allow on a `require-approval` outcome still permits the CR write (desired state), with the approval flow (§6.4) governing the render. Total internal budget 8 s against the 10 s VWC timeout.

### 6.2 Publish-time evaluation

Publish is **Core-orchestrated**: Core calls Gate's **advisory** eval API (`eval_point=publish`) in parallel with Registry shape/referral validation, then commits if allowed. Gate evaluates publish-point packs (`spec.scope.kinds: [publish]`) — artifact shape rules, licenses (`wp.licenseIn`), signing/SBOM requirements — against the staged digest and returns `{decision, decisionId, ruleIds}`. Publish pre-checks evaluate pack rules only: the admission baseline invariants (CR digest pin, Registry publish-state, deploy visibility, k8s identity mapping) describe an existing CR/artifact and do not apply before the artifact exists; the `gate.baseline.default-deny` backstop remains, so a platform with no matching publish rule denies the publish.

- **Deny** ⇒ Core skips the commit and returns `422 policy-denied` + `ruleIds` (fast-feedback UX; the authoritative record is the decision row + Core's audit outcome). **An explicit pre-check deny is an application-level choice by Core, never an authoritative policy decision** — but since Core is the orchestrator, its skip is the platform behavior; Gate records the decision regardless.
- **Unavailable** ⇒ per design-core.md §6.3 the commit may proceed **flagged `policy-pending`** (or the workspace's `publish.fail-closed=true` turns it into a retryable `503`). Gate's obligation is to make the pending state *visible* at admission (§5.7) and to clear it: Core may call the eval API **retrospectively**; an `allow` decision (`decisionId` recorded) lets Core clear the flag (`policy_state → 'clear'`, written via the Registry admin endpoint — Registry remains sole writer).
- **Promotion** (eval point 2): Registry records the requested curation transition and **Core sequences the Gate decision** (`eval_point=promotion`, advisory-to-Registry but authoritative in the flow: a deny blocks the transition commit) before the status change lands. No Registry→Gate call exists in v1.0.

### 6.3 Policy-pending artifact at admission

End-to-end sequencing of the publish-pending closure:

1. Publisher publishes while Gate's eval API is unreachable; Core commits with the `policy-pending` marker (design-core.md §6.3) — Registry persists it as `artifact_versions.policy_state='pending'`, written by Core's service identity via the Registry admin endpoint.
2. **Core path:** a deploy request hits Core's deploy pre-check; Core refuses with `422 policy-pending` (design-core.md §6.4) — fast feedback.
3. **Admission path (the residual):** a GitOps writer applies the `AgentRelease` directly. Gate's webhook evaluates the baseline `gate.baseline.publish-committed` against the §5.7 view ⇒ **deny, `422 policy-pending` problem type** — no deploy-policy re-evaluation of publish-only rules is needed or attempted (publish-only rules are never re-evaluated at admission; the pending marker is the guard).
4. Gate (or Core on Gate's behalf) runs the **retrospective publish eval**; on `allow`, Core writes `policy_state='clear'` (Registry admin endpoint); the §5.7 view refreshes (event-triggered or ≤ 60 s TTL) and the deploy now passes the baseline.
5. Every step 3 deny is a write-ahead decision row with `reason=policy-deny`/`baseline`, correlated by `request_id` into both chains.

E2E coverage for the GitOps-written-release case is a named test in §8.

### 6.4 Approval flow (require-approval → pause → approve → unblock)

```
Writer                Gate webhook            Gate controller        Approver (via Core/CLI)     Operator
   │ CREATE AgentRelease  │                        │                        │                     │
   ├─────────────────────▶│ eval: require-approval │                        │                     │
   │                      │ decision row + Approval (decision_id, change_digest)               │
   │                      │◀─ allow (CR stored) ───┤                        │                     │
   │                      │                        │ PolicyCompliant=False reason=ApprovalPending │
   │                      │                        │ approval.requested event + audit             │
   │                      │                        │◀── decide(approve) via Core's approval proxy ──│ (§5.6 checks)
   │                      │                        │ PolicyCompliant=True reason=Approved         │
   │                      │                        │ decision-id annotation set                   │
   │                      │                        │                        │  condition watch ──▶ renders
```

- **Pause = no render.** The CR exists (desired state is legitimate) but `PolicyCompliant=False/ApprovalPending` keeps the Operator from rendering anything (design-operator.md §4.11/§5.7: the Operator *waits on the condition, it does not interpret policy*). The `MCPArtifact`/`AgentRelease` controllers gate rendering identically.
- **Expiry:** the sweeper flips the Approval to `expired`, the decision to `outcome='applied'` with `reason=ApprovalExpired` (§5.6), and the condition stays `False` — the release renders nothing. The author's remedy is a fresh evaluation (new generation ⇒ new decision + new approval window).
- **Supersede:** an UPDATE that changes the object voids the pending approval (`void_reason=superseded`) and re-opens evaluation.
- **Approver UX:** `wftctl approvals list/decide` (CLI) and the Console approvals inbox both traverse Core's approval proxy; Gate never accepts end-user REST.
- Approval gaming defenses are §7.3's first row.

### 6.5 Fail-closed behavior vs the advisory pre-checks

Exactly two fail-open surfaces exist on the platform and both are **Core's advisory pre-checks** (design-core.md §6.3/§6.4). Gate's binding posture:

| Situation | Behavior |
|---|---|
| Gate pod down / VWC unreachable | apiserver denies (failurePolicy: Fail). Core's pre-check may have allowed — irrelevant; admission decides |
| Policy eval error (CEL/Rego panic, timeout, unknown construct) | Deny naming the unevaluated rules |
| Required input unavailable (Core mapping/quota, Registry view, OCI pull) | Deny naming the rules whose inputs were unavailable + the cause (§5.1 response contract) |
| Input stale (> 60 s) | Treated as unavailable for freshness-sensitive rules (§5.7) |
| Audit write failure | Deny (`fail-closed-audit`) — write-ahead ordering |
| No policy matches the mutating action | Deny (default-deny) |
| Pack in `audit` mode | Recorded as `would_decision`, never gates — the only sanctioned "allow despite a would-deny", and it is explicit, versioned, and audited |

The advisory pre-checks never satisfy, substitute for, or pre-empt admission; Gate never reads a pre-check decision as input to the webhook evaluation (fresh evaluation every time; §3.3). Conversely, admission never trusts its own earlier decision for a *different* generation — every write re-evaluates.

### 6.6 T2 management-cluster pre-flight and per-cluster defense-in-depth

In T2, the enforcement argument is management-cluster-first:

1. **Fleet pre-flight (primary).** Before desired state leaves the management cluster, Fleet requests a Gate pre-flight per per-cluster revision (`eval_point=fleet-preflight`, advisory-graded but *sequencing*: Fleet does not ship a revision that pre-flight denies — Core-orchestrated: Fleet requests pre-flight through Core's hub path; no direct Fleet→Gate call exists). Gate evaluates the same packs against the rendered per-cluster manifest set; `decisionId` + revision are recorded on both chains.
2. **GitOps-delivered renders** are cosign-signed by Fleet with a platform key; the workload agent verifies before apply. Gate's contribution is the pre-flight verdict binding the digest-set.
3. **Per-cluster Gate (defense-in-depth, optional).** Runs the §3.2 restricted profile: same VWC name + `weftplane.io/webhook-owner: gate`, evaluates the **policy snapshot** delivered over the control stream, verifies signatures against bundled roots + the OCI mirror, and **denies on anything it cannot verify** — it can only add denies. Its decisions forward to the management chain (§11); its cache staleness bounds match §5.7.
4. The workload-cluster webhook's absence is not a violation; its *presence* without the management pre-flight would be — the enforcement-presence probe (design-core.md §7.9, keyed on the VWC name/owner annotation) covers the management-cluster case, and the per-cluster probe is a Fleet responsibility (§11).

### 6.7 Audit chain lifecycle

```
evaluate ─▶ decision row INSERT (write-ahead, chain-head serialized) ─▶ respond
                │
                ├─ completion UPDATE (outcome columns only, excluded from hash)
                ├─ CloudEvents: io.weftplane.policy.decided / approval.* (at-least-once, design-core.md §5.6)
                ├─ hourly verifier (tail 10k) ── failure ⇒ alert io.weftplane.audit.verification_failed class
                └─ nightly anchor job ─▶ (head_hash, head_length) ─▶ external append-only sink
                                            receipt → gate.audit_anchors; sink failure ⇒ fail closed after interval + bounded grace (default 24h + 2h = 26h; grace capped at 24h, §4.2)
```

- Chain head serialization is `SELECT … FOR UPDATE` on the head row (admission volume is low; correctness absolute — same trade as design-core.md §6.8).
- Per-cluster (defense-in-depth) stores are embedded, leader-elected, and forwarded to the management chain where they are appended under the management writer — the **only** writer of the `gate` schema in the management Postgres remains the management Gate.
- Tamper evidence: flipping any hashed column breaks the verifier (§8); the active policy set is pinned by `policy_set_hash` in every decision, so "which rules were live" is provable after the fact (§7.3).

### 6.8 Scenario touchpoints

- **Publish:** Gate is a called spoke (Core sequences); publishes may land `policy-pending` and are deploy-blocked until decided (§6.2/§6.3).
- **Discover/inspect:** no Gate role; Registry metadata is advisory context.
- **Deploy:** §6.1 is the central flow; require-approval pauses reconciliation (§6.4).
- **Operate:** budget breach ⇒ the Gateway's runtime decision (§1, evaluation point 4); Gate supplied the compiled policy and records the distribution; policy-constrained fallback (§5.9).
- **Fleet rollout:** §6.6 pre-flight + per-cluster defense-in-depth; rollout abort signals (`Ready`-condition regression) are Fleet's, Gate's verdicts are inputs.
- **Air-gapped:** bundled Fulcio/Rekor roots and key-path verification; no Rekor network access (bundle inclusion proofs); anchors to a local write-once sink (file or HTTPS sink configured by the operator). Rego bundles are deferred (§11) and rejected explicitly by the policy compiler; there is no pre-staged bundle path today.

## 7. Security considerations

### 7.1 Kubernetes RBAC (exact verbs)

Gate's ServiceAccount (`sa/gate`, SPIFFE identity) — deny-by-default, no cluster-scoped writes:

| Resource | Verbs | Why |
|---|---|---|
| `agents.weftplane.io/agentreleases, agentdefinitions, mcpartifacts, agentskills, agentprompts` | get, list, watch | controllers watch; admission reads via informer cache |
| `…/agentreleases, …, agentprompts` (+ `/status` subresources) | update, patch | post-admission writes: decision-id annotation (main resource) + `PolicyCompliant`/`Verified` (status) — §4.3 |
| `agents.weftplane.io/agentpolicies` (+ `/status`) | get, list, watch, update, patch | policy compiler input + Gate-owned status (`PolicyActive`, design-operator.md §4.6) |
| `events.k8s.io/events` | **none** | Gate records audit events as CloudEvents to Core, not Kubernetes Events |
| `coordination.k8s.io/leases` | get, create, update | leader election (the only leader-election RBAC; scoped to the lease namespace) |
| `secrets` | **none** | Gate never reads Secrets via the API. Verification roots/keyrings arrive as **read-only volume mounts** (kubelet-resolved, mirroring design-operator.md §7.1's pattern); provider keys are the Gateway's |
| `configmaps` (own ns) | **none** | policy packs are volume-mounted ConfigMaps; Gate reads no ConfigMaps via the API |
| `namespaces` (cluster-scoped) | get | OQ-studio-10 sandbox-class resolution: read the operator's `weftplane.io/sandbox` label off the live Namespace object (chart `namespaceClass.enabled`; off ⇒ the row is absent and sandbox contexts stay unresolved) |

No `create`/`delete`/`deletecollection` on any `agents.weftplane.io` kind — Gate patches status/annotations, it never creates or removes CRs. Admission requests carry the *writer's* identity in `userInfo`; Gate's own writes are distinguishable by the `weftplane-gate` field manager.

### 7.2 Transport, network policy, and secrets

- **Ports:** 9443 = eval/audit reads + internal ConnectRPC (mTLS, `sa/gate`, platform-signed cert) + liveness `/healthz`; it serves cert-less `POST /admission` only while the dedicated webhook listener is inactive (when `WEFTPLANE_GATE_WEBHOOK_TLS_CERT/KEY` are set, cert-less `POST /admission` on 9443 is refused 401; verified mTLS peers keep the 9443 path); 9444 = dedicated admission-webhook HTTPS listener (chart-managed CA/leaf, TLS without client certs, `POST /admission` only; started when `WEFTPLANE_GATE_WEBHOOK_TLS_CERT/KEY` are set, `WEFTPLANE_GATE_WEBHOOK_ADDR` default `:9444`; `ReadHeaderTimeout` 5s, `ReadTimeout` 30s, `WriteTimeout` 30s, `IdleTimeout` 60s); 8081 = ops (`/healthz`, `/readyz`, `/metrics`).
- **NetworkPolicy:** default-deny both directions in `weftplane-system`, fail-closed: CIDR lists default `[]` and any-source opt-ins default `false` (no `0.0.0.0/0` defaults); ingress sources are split by listener: kube-apiserver → 9444 only (`apiserverIngressCIDRs` / `apiserverIngressAllowAny`; 9444 admits no namespace peers); namespace peers (release namespace via `allowReleaseNamespace` + `allowedPeerNamespaces`) → 9443 only (mTLS `sa/core` eval API, approval proxy, promotion sequencing; gateway runtime-policy pull, see design-gateway.md); 9443 admits no CIDR blocks. CIDR lists are strictly validated at render (`<ip>/<prefix>`, IPv4 octets 0–255 / prefix 0–32, IPv6 hex groups with at most one `::` and prefix 0–128, no whitespace/zone); malformed entries fail the render and any `/0` catch-all is rejected unless the list's `allowAny` boolean is `true`. Explicit egress allows: gate → core:9443, gate → registry:9443 (both mTLS), gate → OCI backend:443 (digest pulls), gate → Fulcio/Rekor:443 (online mode only), gate → postgres:5432, gate → DNS, anchor job → sink:443; per-cluster audit-forward egress in T2/T3 is future work (§11). Nothing else.
- **Request hygiene:** `X-Request-Id` propagated on every internal call; `POST /admission` bodies are capped at 4 MiB on both 9443 and 9444 (oversized review ⇒ `allowed: false`, `status.code: 413`, HTTP 200, never evaluated); admission bodies are never logged at info level (CRs contain no secrets, but `values` snapshots in approvals are access-controlled); log deny-list per design-core.md §7.6.
- **Webhook availability:** 2+ replicas, PDB `minAvailable: 1`; install/upgrade ordering per §5.1; the webhook cert is auto-created if the Secret is absent, reused via lookup when present, and not auto-renewed — manual rotation is deleting the Secret plus `helm upgrade` (regenerates the pair, updates the VWC `caBundle` in the same apply, and the pod-template `checksum/webhook-cert` annotation rolls the pods; with `failurePolicy: Fail` expect a short fail-closed window while the pods roll). Gate on the deploy critical path is an explicit trade-off — runbooks in §9.

### 7.3 Threat model (approval gaming, policy bypass, registry poisoning)

Gate carries the adversarial analysis for the policy layer. Inheriting the platform trust model ([design-platform.md §4](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md)): publishers untrusted, network untrusted, other tenants untrusted; Gate assumes a hostile writer on every path it watches.

| Threat | Vector | Mitigation |
|---|---|---|
| Approval gaming | Author approves own deploy; approval reused across changed objects; expired approval replay; group membership gamed post-hoc | Binding to `decision_id` + `change_digest` (§5.6); author-exclusion + identity re-verified at decide time (service accounts can never decide); expiry auto-denies; supersede-on-generation-change; group expansion at decide time; every transition audited in the Gate chain |
| Policy bypass | VWC stripped or weakened; rule silently skipped; policy CR edited mid-flight; Rego bundle swapped | `failurePolicy: Fail` + the design-core.md §7.9 probe keyed on name/owner annotation; unknown construct ⇒ unevaluated ⇒ deny; `policy_set_hash` pinned into every decision row (post-hoc proof of live rules); bundles digest-pinned + cosign-verified; policy changes not admission-gated but RBAC-guarded, audited, and versioned activations |
| Registry poisoning | Compromised/misleading verification metadata; tombstone hidden; cross-workspace name confusion | Gate-local cosign verification is authoritative (§5.8); divergence logged; tombstone + visibility + publish-state re-checked per decision (§5.2 baseline); referral digests re-validated against recorded values; 404-equivalence (no existence oracle) preserved by using only the view fields needed for the decision |
| CEL injection / rule DoS | Malicious or sloppy policy expression loops, leaks, or times out | Compile-time cost budget + 4 KiB cap; no IO built-ins; eval timeout ⇒ unevaluated ⇒ deny; policy authorship is admin-gated (RBAC) |
| Admission DoS | Input fetch storms, cache poisoning via churned digests | Per-input 2 s budgets, bounded caches (60 s/10 s TTLs), per-request eval budget 8 s < 10 s VWC timeout; HPA on admission latency (§9) |
| Decision repudiation | "I never denied that" | Write-ahead hash-chained decisions, `policy_set_hash`, external anchors; two independent chains |
| Fail-open by config | `gate.enforced=false` misused; audit-mode pack left shadowing | The flag is deliberate and prints a security warning; standalone installs only (§3.2); audit-mode packs are visible (`would_decision` metrics) with an activation-age alert |

## 8. Testing strategy

| Suite | Covers |
|---|---|
| **Contract tests** (fixtures package consumed by Core/Operator/CLI CI) | Webhook request/response shapes (allow/deny/fail-closed bodies incl. unevaluated-rule naming); eval API request/response; decision projection schema; `weftplane.io/webhook-owner: gate` stamp; VWC rules exactly the 3 kinds × CREATE/UPDATE |
| **Admission fail-closed tests** | Gate down (apiserver-level deny); eval error; each input unavailable (Core map, quota, Registry view, OCI) ⇒ deny with named rules; audit-write failure ⇒ deny; staleness > 60 s ⇒ unavailable |
| **Policy-pending e2e** | Commit-under-unavailable ⇒ `policy-pending`; **GitOps-written `AgentRelease` for a policy-pending digest denied at admission**; retrospective eval clears it; unknown digest denied; tombstoned digest denied |
| **Approval e2e** | require-approval → CR stored, no render; approve via Core proxy → render unblocks; self-approval refused; supersede on new generation; expiry ⇒ `ApprovalExpired`; service-account decide refused |
| **Combinator + DSL unit tests** | §5.2 precedence table property tests (deny>approval>allow>default); unknown built-in ⇒ compile error; eval timeout ⇒ deny; audit-mode `would_decision` never gates; Rego bundle: verified-activate, unsigned-reject, timeout ⇒ deny |
| **Verification engine tests** | Fixture signatures (valid bundle, expired chain, wrong identity, no Rekor entry) vs Gate-local outcomes; scan-age boundaries; SBOM/SLSA presence; referral digest mismatch ⇒ deny; config media-type mismatch ⇒ deny; referral-signature matrix — signed/unsigned/expired/unevaluated internal referrals on an artifact-bearing CR ⇒ enforced or `gate.baseline.referrals-verified` deny naming the referral, `sha256:external` exempt |
| **Chain/audit tests** | Hash property tests; tamper fuzz (flip any hashed column ⇒ verifier fails); completion UPDATE doesn't invalidate; anchor job + sink receipt verify; activation/deactivation never requires an out-of-role write (append-only `policy_revisions`) |
| **Condition-writer tests (envtest)** | Gate writes exactly the design-operator.md §4.11 rows; condition-scoped SSA patches; never touches `Ready`/`Placed`/`SyncFailed`; 409 retry; observedGeneration; AgentPolicy `PolicyActive`; Gate's own annotation patch never produces an enforcing decision (self-write short-circuit, §5.1) |
| **Probe drill** | Delete Gate's VWC ⇒ Core refuses new AgentRelease writes (`503 policy-enforcement-absent`); deleting only the Operator's webhook does **not** satisfy the probe |
| **Load** | Local cluster + Prometheus: 100 concurrent admission creates p99 ≤ 500 ms warm; cache-hit ratio; webhook timeout never hit |

Cross-repo gate: a contract-fixtures bump is a contract change and ships with a release-notes entry; the Gate release may not cut if Core/Operator consumer suites fail against the new fixtures.

## 9. Deployment and operations

- **Chart:** `weftplane-gate` Helm chart (standalone-installable next to the Operator; umbrella-chart default). Values: `replicaCount` (2), `podDisruptionBudget.*` (`minAvailable: 1`), `autoscaling.*` (T3 HPA), `leaderElection.*` (Lease-only RBAC), `enforced` (maps to `gate.enforced`, default true; `false` prints a security warning and is intended for standalone installs only — §3.2), `image.digest` (optional `sha256:<64 hex>` pin), `webhook.*` (`enabled`, `port` 9444, `certSecretName`, `caValidityDays`, `certValidityDays`; in-chart webhook CA/leaf + VWC), policy pack seeds, verification roots secret ref (volume-mounted), `anchor.*` sink/interval/grace, `anchor.persistence.fsGroup` for PVC writes, `verifier.*` schedule, `retention.months`, and fail-closed `networkPolicy.*` (`apiserverIngressCIDRs`/`apiserverIngressAllowAny` for webhook port 9444 only, `opsIngressCIDRs`/`opsIngressAllowAny`, `allowEgressCIDRs`/`egressAllowAny`, `allowReleaseNamespace`/`allowedPeerNamespaces` for 9443 only, `apiserverPodPorts` default `[]`; strict CIDR validation at render with `/0` catch-all opt-in via the matching `allowAny` boolean; empty/false renders no rule).
- **OCI backend naming:** host-ful repo values strip the first segment when it is the OCI backend service name — the `GATE_OCI_HOST` override or the default `weftplane-oci`; a workspace namespace must not be named the backend service name (or the `GATE_OCI_HOST` value), or its host-ful repo values mis-strip and deny (fail-closed).
- **Ports/runtime:** 9443 (ConnectRPC + mTLS surfaces + `/healthz`; cert-less `/admission` only when the dedicated webhook listener is inactive), 9444 (dedicated webhook HTTPS listener, timeouts ReadHeader 5s/Read 30s/Write 30s/Idle 60s; 4 MiB body cap on both listeners), 8081 ops; resources baseline requests 250 m/256 Mi, limits 1 CPU/512 Mi; PDB `minAvailable: 1`; securityContext identical to design-operator.md §9.2 (`runAsNonRoot`, read-only rootfs, dropped capabilities, seccomp RuntimeDefault), plus `fsGroup` for the file-sink volume when anchoring uses a PVC.
- **HA:** 2+ replicas; webhook and eval API served by all replicas; background controllers (approval sweep, event forwarder, anchor/verifier runner) leader-elected over a `coordination.k8s.io/v1` Lease (per-cluster profile leader-elected per cluster when shipped); leader-election lease-round failures surface immediately on `gate_leader_election_healthy` / `gate_leader_election_errors_total`, while the `/readyz` `leader-election` check fails only after 3 consecutive failed rounds or failures passing the renew deadline without a successful round; HPA on CPU baseline plus opt-in admission-latency metric in T3.
- **Metrics:** `gate_admission_decisions_total{decision,eval_point,rule_id,reason}` (advisory/shadow outcomes labeled `decision="would-<decision>"`), `gate_admission_duration_seconds`, `gate_input_staleness_seconds{source}`, `gate_policy_compile_errors_total`, `gate_policy_active_set_hash` (superseded hash series deleted, not zeroed), `gate_audit_chain_head_age`, `gate_approval_pending_count`, `gate_condition_write_lag_seconds` (stamp-write latency, not end-to-end decision-to-condition lag), `gate_publish_state_cache_hit_ratio`, `gate_leader_election_healthy`, `gate_leader_election_errors_total`. Store-error gauges expose `NaN` rather than misleading `0`.
- **Alerts/runbooks:** unevaluated-deny spike (input outage), `gate_audit_chain_head_age` > 26 h (anchor job failing), condition-stamp write lag > 5 s, approval backlog, leader-election failures, VWC-absent (pairs with design-core.md §7.9's refusal).
- **Probes:** `/healthz` = process; `/readyz` = DB reachable + compiled policy set loaded + chain writable + (when enabled) leader-election rounds healthy beyond the debounce (3 consecutive failures or renew deadline exceeded); single transient lease-round failures keep readiness green while surfacing on health metrics. Registry/Core **not** in readiness — an input outage is admission-affecting but the process is up (denies carry the cause); compounding readiness failures would hide the real signal.
- **Air-gap:** bundled roots, offline verify, local anchor sink; no egress beyond the OCI mirror and Postgres. Upgrade: policy-set activation is atomic (previous set serves until the new compiles); webhook config changes follow the §5.1 ordering.

## 10. Risks

| # | Risk | Impact | Mitigation |
|---|---|---|---|
| 1 | Gate on the deploy critical path turns input outages into deploy outages | Deploy friction; teams tempted to disable | Bounded staleness + caches; deny-with-cause messaging (runbook per cause); HA; SLO p99 ≤ 500 ms warm; explicit opt-out for standalone installs only (§3.2) |
| 2 | Publish-state endpoint timing shifts on the Registry/Core side | policy-pending visibility degrades | Contract fixed in §5.7 and stub-tested; input unavailability denies closed with a named cause (§5.7) |
| 3 | Policy DSL grows into a second language | Maintenance, review burden | Fixed versioned built-in set; anything more → Rego; cost-budgeted CEL; Console authoring is future work (§11) |
| 4 | Chain-head serialization limits admission throughput | Latency under burst | Decisions are per-mutation (low volume); measured in load tests (§8); batch/pipelined appends later if needed |
| 5 | Multi-writer conditions on Operator-owned kinds | Condition clobbering | Exactly-one-writer matrix (§4.3); condition-scoped SSA field manager; envtest assertions both repos |
| 6 | Per-cluster defense-in-depth drifts from management policy set | False confidence | Versioned snapshots distributed over the control stream; staleness ⇒ deny (§11) |
| 7 | Approval flow deadlock: approver pool unavailable | Deploy stalls (by design, but operationally painful) | Expiry bounds the stall (deny, not forever); approval inbox alerts; quorum via groups |
| 8 | Hub-and-spoke ambiguity over Gate→Registry reads | Cross-doc inconsistency | Read-only Registry metadata reads documented as the exception (§3.3); NetworkPolicy allowlists the path (design-registry.md §7.5); the umbrella decision log records it |

## 11. Open items and intentional deferrals

Additive or profile-scoped future work; none of these gate the core admission, verification, audit, or approval paths. Each row records its current disposition so the deferral is explicit rather than an unstated gap.

| Item | Description | Status | Rationale / coordination |
|---|---|---|---|
| Per-cluster defense-in-depth profile | Policy-snapshot distribution and audit-forwarding channel over the Fleet control stream, plus the workload-cluster counterpart to the enforcement-presence probe (design-core.md §7.9) | **Deferred** | Fleet owns the control-stream snapshot/audit-forwarding and probe contract (`design-fleet.md`); management-cluster Gate remains the primary enforcement point (§3.2). |
| Air-gapped Fulcio/Rekor mirror | Local Rekor mirror vs bundle-only verification; mirror refresh procedure | **Partially shipped — network mirror deferred** | Gate ships bundled roots, offline bundle-only verification, and local file/HTTPS append-only anchor sinks (§6.8). A network Rekor mirror and its refresh procedure remain deferred with the air-gap profile; offline verification does not require one. |
| Runtime-policy contract evolution | Additive schema growth under `wfpolicy/v1` (§5.9), co-owned field shapes | **Deferred — joint evolution** | Additive changes are coordinated with Gateway (`design-gateway.md`); `wfpolicy/v1` remains the stable distributed contract. |
| `severity` field on `AgentPolicy` rules | Additive `v1alpha1` schema change (§5.2), plus policy-pack authoring UX | **Gate side shipped; Operator/Console side deferred** | Gate policy rules already accept and validate `severity` (`info|low|medium|high|critical`, default `medium`) and include it in the active set hash and decision records. The Operator CRD schema change and Console authoring UX remain with Operator and Console respectively. |
| Approval delegation | Not supported in v1.0 — use groups (§5.6); revisit semantics with Core IAM | **Deferred** | Group eligibility is supported; delegated approval semantics require Core IAM coordination before Gate can bind them safely. |
| Rego bundle support | Specified in §5.4; lands after the built-in CEL set is proven in deployment | **Deferred — explicit rejection** | Gate supports CEL policy packs only; a rule declaring `type: rego` is rejected at compile time with an explicit deferred-design message so misconfiguration fails closed and loudly. |
| Console policy authoring UX | Authoring/editing policy packs and `AgentPolicy` rules from Studio/Console | **Deferred — Console-owned** | Gate validates and loads packs; the authoring surface belongs to Console and depends on Operator schema additions above. |

## 12. Design decisions

| # | Decision | Rationale | Alternatives |
|---|---|---|---|
| 1 | CEL-primary with a **fixed, versioned built-in set** (`gate.weftplane.io/v1`, §5.3); unknown built-ins fail compile; eval errors/unknowns deny | Predictable fail-closed behavior; avoids a second policy language | Open-ended CEL libraries (rejected: DSL sprawl); OPA-only (rejected: loses Kubernetes-native weight for common rules) |
| 2 | Webhook contract exactly per §5.1: name `weftplane-gate-policy.weftplane.io`, `failurePolicy: Fail`, 3 kinds × CREATE/UPDATE, owner annotation `weftplane.io/webhook-owner: gate` | Fail-closed admission plus a stable identity for the enforcement-presence probe (design-core.md §7.9); independence from the Operator's webhook | Matching all 8 kinds (rejected: skills/prompts verify post-admission; policy writes must not admission-deadlock) |
| 3 | **Decision-id annotation + `PolicyCompliant`/`Verified` are written post-admission by Gate's controller** — never at admission | A validating webhook cannot mutate; status writes belong after admission | Mutating webhook (rejected) |
| 4 | Publish-state visibility via a **direct Registry pull** (60 s cache; ≤ 60 s staleness, unavailable ⇒ deny) of Registry's `policy_state` (sole writer: Core's service identity, via the Registry admin endpoint); unknown digest ⇒ deny | §5.7: publish state is Registry metadata like verification status — the documented read exception (§3.3) and design-registry.md §7.5's allowlist already cover the path; a Core-served hop would add a new endpoint without adding a trust property; Registry stays system of record; push would add an at-least-once write path across the chain-independence boundary (§4.2) | Core-served snapshot (superseded: new Core endpoint + extra hop for a fact Gate may read directly under the sanctioned exception); Core→Gate push (rejected: staleness + new write path); webhook-synchronous per-request fetch (rejected: latency, availability coupling without cache) |
| 5 | Audit: write-ahead hash-chained `gate.decisions`; least-privilege DB role (see §4.1 grant matrix) with guarded completion updates; nightly external anchor; 24-month default retention | Fail-closed audit durability (§4.2); independently verifiable chains; mirrors design-core.md §6.8's proven pattern | Post-hoc audit writes (rejected: audit-write failure must block the audited action); shared chain with Core (rejected: the chains must be independently verifiable) |
| 6 | `require-approval` **allows the desired-state write** but blocks render via `PolicyCompliant=False/ApprovalPending`; Approval binds decision_id + change digest; author self-approval blocked; expiry auto-denies | The Operator waits on conditions (design-operator.md §4.11); approvals bind decision + digest; holding beats allowing | Deny-until-approved (rejected: CR churn, no pause semantics, breaks the operator's condition-wait) |
| 7 | Gate verifies signatures **independently** at admission (own cosign, bundled roots); Registry metadata is evidence | Defense against registry poisoning (§7.3) | Trust Registry `cosign_status` (rejected: single point of compromise) |
| 8 | Topology modes: T0 lite/full single-replica (disableable with a warning; standalone installs only), T1 full HA, T2/T3 management-first + optional defense-in-depth per-cluster profile | Management-first enforcement (§3.2); per-cluster Gate is defense-in-depth; design-operator.md §9.4 books its cost | Mandatory per-cluster Gate (rejected: cost; defense-in-depth posture) |
| 9 | Rego bundles: OCI + digest-pinned, cosign-verified vs platform trust root before activation, embedded OPA, 100 ms/rule timeout, fail-closed | Bundles are supply-chain input and must be verified; keeps the escape hatch without a new trust hole | Signature-optional bundles (rejected: supply-chain input) |
| 10 | `AgentPolicy` writes are **not** admission-gated; activation is compiler-driven, versioned, audited (`policy_revisions`), bad compiles never unload the previous set | Avoids the bootstrap deadlock of Gate evaluating its own config; audit coverage (§5.5); safe rollbacks | Admission-gating policy writes (rejected: bootstrap deadlock, evaluation recursion) |
| 11 | Combinator: deny > require-approval > allow > default-deny; audit-mode packs record `would_decision` and never gate | Binding decision semantics (§5.2); holding beats allowing; enables shadow-rolling packs | Scope-weighted override (rejected: no implicit override across scopes; the combinator is flat) |
| 12 | Baseline invariants enforced in every mode, non-disableable, reported as `gate.baseline.*` rule IDs | Digest pins, deploy visibility, publish state, and quotas must hold even with zero packs; a complete safety floor is required in every mode | Everything policy-driven (rejected: an empty policy set would be vacuous) |
| 13 | Input dependencies: Core (identity mapping, quota) + Registry (verification metadata, resolve, pull-credentials, publish state) over mTLS with per-input budgets and 60 s staleness; failures deny | Fail-closed inputs (§5.1, §5.7); §3.3 table | Hub-only fan-in via Core for Registry metadata (rejected: the documented read exception sanctions direct reads; latency) |






