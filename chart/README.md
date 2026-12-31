# weftplane-gate chart

Helm chart for Weftplane Gate
([repo](https://github.com/weftplane/weftplane-gate)).

## Install

Pinned OCI release (current release 1.0.8; chart tags are bare semver, image
tags carry the `v` prefix in the same-name GHCR package):

```sh
helm pull oci://ghcr.io/weftplane/weftplane-gate --version 1.0.8
helm install weftplane-gate ./weftplane-gate-1.0.8.tgz \
  -n weftplane-system --create-namespace --values values.yaml
```

From a checkout:

```sh
helm install weftplane-gate ./chart -n weftplane-system --create-namespace
```

## Required values

`registry.url` and `core.url` are **required for admission to allow
anything**. Unset, every admission denies fail-closed: the record input
denies without Registry C2 records (`values.yaml`: "every admission denies
fail-closed on the record input"), and the identity-mapping and quota
inputs deny without Core's internal API. A default install that sets
neither produces a gate that denies every admission. Example:

```yaml
registry:
  url: http://weftplane-registry.weftplane.svc:8080
core:
  url: http://weftplane-core.weftplane.svc:9443
  tls:
    # sa/gate client keypair (CN=sa/gate, signed by Core's client CA)
    existingSecret: weftplane-gate-core-tls
    # CA bundle verifying Core's server certificate
    clientCASecret: weftplane-gate-core-ca
```

`core.url` speaks mTLS ConnectRPC on Core's `:9443`, so the `core.tls.*`
secrets above are required alongside it.

## Trust material

The verification roots (`roots.keyringFile` / `rekorFile` / `fulcioFile`)
and the sa/gate client CA are plain PEM files — generate P-256 key
material with the named-curve default:

```sh
openssl ecparam -name prime256v1 -genkey -noout -out key.pem
# Self-signed root (e.g. for the client CA bundle):
openssl req -new -x509 -key key.pem -sha256 -days 3650 \
  -subj "/CN=weftplane-client-ca" -out ca.crt
```

**macOS warning**: `/usr/bin/openssl` is LibreSSL. Never pass
`-param_enc explicit` — Go's `crypto/x509` rejects explicit-curve EC
keys; the named-curve form above is the one it parses.

## Policy packs

The gate loads its policy packs once at startup from
`GATE_POLICIES_FILE`. The chart offers exactly one source at a time;
setting more than one fails the render with a clear message rather than
silently picking a winner.

```yaml
# Inline — rendered into the gate-packs ConfigMap and mounted for you:
policyPacks:
  - name: baseline
    mode: hard # hard gates admission; audit records would_decision only
    rules:
      - id: gate.example.deny-uncommitted
        expression: artifact.publishState != "committed"
        action: deny # allow | deny | require-approval
        severity: high
        message: only committed artifacts are admitted
```

Expressions are CEL over the lite built-in environment, which declares
only `request`, `artifact`, `quota`, and `now` (plus the `wp.*`
functions such as `wp.signatureVerified()`). Referencing any other
identifier is a compile error: `policy.NewEngine` exits at startup and
the pod crash-loops, so validate packs against that environment rather
than a generic CEL setup. Rules accept `severity` (`info`, `low`,
`medium`, `high`, `critical`; default `medium`, included in the active
set hash and decision records). Rule `type` is `cel` (or omitted); a
`type: rego` rule is rejected explicitly — Rego bundles are deferred
per design-gate §11.

```yaml
# Existing ConfigMap in the RELEASE NAMESPACE (must carry a packs.json key):
policyPacksConfigMap: my-gate-packs
```

```yaml
# External file path — you provide the volume/mount:
policyPacksFile: /etc/weftplane-gate/policies/packs.json
```

Inline and existing-ConfigMap sources mount at
`/etc/weftplane-gate/policies` (read-only) with
`GATE_POLICIES_FILE=/etc/weftplane-gate/policies/packs.json`. A
`checksum/policy-packs` annotation on the pod template rolls the pod when
the packs change: for inline packs it hashes the rendered JSON; for an
existing ConfigMap it hashes the live data via the cluster `lookup`
(empty under `helm template`/`lint`, which yields a stable hash). The
referenced ConfigMap must live in the **release namespace** — both the
`lookup` and the volume reference resolve there, not in the chart's own
namespace. Because the rendered ConfigMap name is fixed (`gate-packs`),
run one Gate release per namespace when using inline packs.

## Values

| Key | Default | Description |
|---|---|---|
| `replicaCount` | `2` | Deployment replicas when HPA is disabled (T1 default) |
| `podDisruptionBudget.enabled` / `minAvailable` | `true` / `1` | PDB keeping at least one admission replica available during disruptions |
| `autoscaling.enabled` | `false` | T3 HPA (`autoscaling/v2`); when enabled the Deployment omits `replicas` and scales between `minReplicas`/`maxReplicas` (defaults 2/10) on CPU utilization (`targetCPUUtilizationPercentage: 70`). Optional `autoscaling.admissionLatency.enabled` adds a Pods metric for `gate_admission_duration_seconds` (requires prometheus-adapter) |
| `leaderElection.enabled` / `leaseName` / `namespace` | `true` / `weftplane-gate` / release namespace | Lease-based leader election (`coordination.k8s.io/v1`) for background controllers (approval sweep, event forwarder, anchor/verifier runner); all replicas serve admission and eval. Creates Role/RoleBinding granting only `get`/`create`/`update` on Leases in the lease namespace — no Events, ConfigMaps, Namespaces, or Secrets |
| `enforced` | `true` | Maps to `GATE_ENFORCED` / design `gate.enforced`. `false` runs advisory Gate-lite mode: verdicts are recorded with `would_decision` but always allowed, the process prints a SECURITY WARNING, and no VWC is rendered. Standalone installs only |
| `anchor.enabled` | `true` | Nightly audit anchoring + verifier runner. `anchor.sink.url` (HTTPS append endpoint, optional `anchor.sink.tokenSecretName`/`tokenSecretKey`) or `anchor.sink.filePath` (default `/var/lib/weftplane-gate/anchors/anchors.jsonl`); file sink mounts `anchor.persistence.existingClaim` when set, else an emptyDir. Whenever the file sink is used, the pod gets `fsGroup: anchor.persistence.fsGroup` |
| `anchor.persistence.fsGroup` | `65532` | Pod `fsGroup` applied to the file-sink volume so UID 65532 can write a PVC; set to match the volume's provisioned group or `0` to leave `fsGroup` unset |
| `anchor.interval` / `retryInterval` / `grace` | `24h` / `15m` / `2h` | Anchor cadence, retry cadence, and freshness grace after the interval (default 26h alert shape; grace capped at 24h; past `interval+grace` admission fails closed) |
| `verifier.tailInterval` / `tailSize` / `fullInterval` | `1h` / `10000` / `168h` | Hourly tail verification size and weekly full scan schedule |
| `retention.months` | `24` | Default retention documented to operators; deletion is explicit via `/weftplane-gate-retention`, never a background job |
| `image.repository` | `ghcr.io/weftplane/weftplane-gate` | Container image |
| `image.tag` | `""` (chart `appVersion`) | Image tag (ignored when `image.digest` is set) |
| `image.digest` | `""` | Optional digest pin: `sha256:<64 lowercase hex>`. When set the image renders as `repository@digest` (tag ignored); malformed values fail the render |
| `image.pullPolicy` | `IfNotPresent` | Image pull policy |
| `imagePullSecrets` | `[]` | Pull secrets for private registries |
| `opsPort` | `8081` | Ops port (`/healthz`, `/readyz`, `/metrics`) |
| `admissionPort` | `9443` | Eval API + decision/audit reads + mTLS surfaces (TLS); also serves the legacy cert-less `POST /admission` only when the dedicated webhook listener is inactive. When `WEFTPLANE_GATE_WEBHOOK_TLS_CERT/KEY` are set, cert-less `/admission` on 9443 is refused (401); verified mTLS peers keep the 9443 path |
| `service.opsPort` / `service.admissionPort` | `8081` / `9443` | Service ports |
| `tls.secretName` | `""` | Secret with `tls.crt`/`tls.key` terminating 9443 (platform-signed serving cert for mTLS clients); empty = plaintext (dev only, logged). No longer read for the VWC `caBundle` |
| `tls.clientCAKey` | `""` | CA-bundle key in `tls.secretName` enabling client mTLS. **Without it the gate refuses to serve eval/audit/approvals on 9443** (only `/healthz` — plus the cert-less webhook while the dedicated webhook listener is inactive — answers) |
| `webhook.enabled` | `true` | §5.1 dedicated HTTPS webhook listener + chart-managed cert Secret + `ValidatingWebhookConfiguration` (VWC itself also requires `enforced: true`). Matches CREATE/UPDATE on `agentreleases`, `agentdefinitions`, `mcpartifacts`; `failurePolicy: Fail`; owner annotation `weftplane.io/webhook-owner: gate`. Set `false` only when admission is wired out-of-band (also removes the webhook Service port, cert Secret, and listener env). With it enabled, cert-less `POST /admission` on 9443 is refused. Must be a boolean |
| `webhook.port` | `9444` | Dedicated webhook HTTPS port: `containerPort`, Service `webhook` port, `clientConfig.port`, and `WEFTPLANE_GATE_WEBHOOK_ADDR` |
| `webhook.certSecretName` | `""` (`<fullname>-webhook-cert`) | Name of the chart-managed `kubernetes.io/tls` webhook cert Secret (keys `tls.crt`, `tls.key`, `ca.crt`), mounted at `/etc/weftplane-gate/webhook-tls` |
| `webhook.caValidityDays` / `webhook.certValidityDays` | `3650` / `825` | Generated webhook CA / leaf validity in days. The cert is auto-created if the Secret is absent and reused via lookup when present; it is NOT auto-renewed (manual rotation: delete the Secret + `helm upgrade`, which regenerates the pair, updates the VWC `caBundle`, and rolls the pods via the `checksum/webhook-cert` annotation) |
| `postgres.existingSecret` / `postgres.secretKey` | `""` / `url` | Secret carrying the credential-bearing DSN (the only DSN source — no plaintext value is rendered) |
| `networkPolicy.*` | `enabled: true` | Fail-closed default-deny NetworkPolicy: no `0.0.0.0/0` defaults. Sources are split by listener: `admissionPort` 9443 admits ONLY namespace peers (`allowReleaseNamespace` + `allowedPeerNamespaces`); the dedicated webhook port 9444 (when `webhook.enabled`) admits ONLY `apiserverIngressCIDRs`/`apiserverIngressAllowAny`; ops port 8081 from `opsIngressCIDRs`/`opsIngressAllowAny`; egress backends from `allowEgressCIDRs`/`egressAllowAny` plus pod ports. An empty/false peer renders no rule; cluster DNS is always allowed. `networkPolicy.enabled` must be a real boolean (a null or non-boolean value fails the render). Set `networkPolicy.enabled=false` (for clusters with an external default-deny policy) to omit the NetworkPolicy and skip CIDR/opt-in validation |
| `networkPolicy.apiserverIngressCIDRs` / `apiserverIngressAllowAny` | `[]` / `false` | Apiserver source CIDRs admitted ONLY to the dedicated webhook port (`webhook.port`, 9444); `true` renders the legacy `0.0.0.0/0` opt-in. Never admits 9443. Pin to your control-plane/apiserver CIDR(s); strict CIDR validation, and any `/0` catch-all requires `apiserverIngressAllowAny: true` |
| `networkPolicy.opsIngressCIDRs` / `opsIngressAllowAny` | `[]` / `false` | Source CIDRs (or `true` for `0.0.0.0/0`) for the ops port (`/healthz`, `/readyz`, `/metrics`). Set node/probe and monitoring CIDRs in production; `/0` catch-all requires `opsIngressAllowAny: true` |
| `networkPolicy.allowEgressCIDRs` / `egressAllowAny` | `[]` / `false` | Destination CIDRs (or `true` for `0.0.0.0/0`) for egress to registry/Core/Postgres (443/9443/5432 + pod ports); on post-DNAT CNIs cover node/pod destination IPs; `/0` catch-all requires `egressAllowAny: true` |
| `networkPolicy.allowReleaseNamespace` / `allowedPeerNamespaces` | `true` / `[]` | Namespace peers admitted to the 9443 mTLS surfaces (Core/Gateway/Console calls) only; release namespace by default. Never admitted to webhook port 9444 |
| `networkPolicy.registryPodPorts` | `[5000, 8080]` | Registry **pod** ports (policies match post-DNAT, so ClusterIP calls surface the backing pod's port, not 443) — a missing port makes `Record()` fail-closed-deny |
| `networkPolicy.apiserverPodPorts` | `[]` | kube-apiserver pod ports added as TCP egress (e.g. `[6443]` for post-DNAT CNIs, where the default/kubernetes endpoint surfaces `nodeIP:6443`); without `6443` the namespace-class source and condition writer blackhole |
| `gateServiceAccount` | `""` (computed) | Gate's own SA identity string (self-write short-circuit, §5.1). Empty = computed as `system:serviceaccount:<release namespace>:<fullname>` — the exact subject of the pod's `serviceAccountName` — so the pin matches **any** release name and namespace. Override only if you rename the SA out-of-band |
| `policyPacks` | unset | Inline policy packs: a YAML list (`[{name,mode,rules}]`) or the `{"packs":[...]}` envelope, or a raw JSON string (emitted verbatim). Rendered into the `gate-packs` ConfigMap (key `packs.json`), mounted at `/etc/weftplane-gate/policies` with `GATE_POLICIES_FILE=/etc/weftplane-gate/policies/packs.json`; a checksum annotation rolls the pod when the packs change. Mutually exclusive with the two sources below |
| `policyPacksConfigMap` | `""` | Name of an existing ConfigMap (release namespace) carrying `packs.json`, used instead of rendering one. Same mount and env; the pod template hashes the ConfigMap's live data via the cluster lookup so edits roll the pod (empty under `helm template`/`lint`) |
| `policyPacksFile` | `""` | External path to policy-packs JSON, for installs that mount the file themselves (the chart renders no volume for it). Mutually exclusive with the two sources above. Absent: the baseline invariants + default-deny enforce |
| `policyClients` | `"sa/gateway"` | Comma-separated caller identities allowed to Get compiled policy documents over mTLS (byte-exact principal format; mounts only with `tls.clientCAKey` set) |
| `registry.url` | `""` | **REQUIRED for admission to allow**: Registry C2 records URL — the publish-state-at-admission source. Unset ⇒ every admission denies fail-closed on the record input |
| `core.url` | `""` | **REQUIRED for identity mapping + quota**: Core internal API (`:9443`, mTLS ConnectRPC). Unset ⇒ those inputs deny fail-closed |
| `core.tls.existingSecret` / `clientCASecret` | `""` | The sa/gate client keypair and Core's client-CA bundle (key names mirror Core's chart) |
| `roots.keyringFile` / `rekorFile` / `fulcioFile` | `""` | PEM paths for Gate-local verification roots |
| `roots.existingSecret` | `""` | Secret mounted at `/etc/weftplane-gate/roots` |
| `roots.identityAllowlist` | `""` | Regexp the signing certificate's SANs must match (§5.8.1 identity allowlist; key-path bundles skip it) |
| `roots.ociBackend` | `""` | OCI registry for digest pulls (e.g. `https://ghcr.io`) |
| `roots.ociCredentialsSecret` | `""` | Secret (`username`/`password` keys) for the §5.8.1 pulls; optional for anonymous-read backends |
| `conditionWriter.enabled` | `true` | §6.4 condition writer: stamps `PolicyCompliant` on operator CRs post-admission (creates SA + RBAC and mounts the SA token). Writer-off plus a require-approval verdict parks forever |
| `conditionWriter.namespaces` | `[]` | Namespaces granted the status-subresource writes via per-namespace RoleBindings. Empty (the default) falls back to the release namespace, so the default install binds the writer there; a non-empty list overrides the default (duplicates are deduped). Writes landing in namespaces outside the bound set are a logged missed stamp |
| `conditionWriter.clusterScoped` | `false` | Replace the per-namespace RoleBindings with one ClusterRoleBinding for cluster-wide status writes (covers namespaces no static list can name, e.g. operator-materialized `wp-sbx-*`) |
| `namespaceClass.enabled` | `false` | Namespace-class source: read the live Namespace object so admissions in `weftplane.io/sandbox=true` namespaces evaluate under a sandbox context. OFF leaves the class unresolved (approval requirements stay enforced) |
| `sandboxRuns.enabled` | `true` | Run-lease resolution: the run-lease policy key (`run:<runId>`, judge form `run:<runId>/grader:<gid>`) resolves through the run's write-once SandboxRun CR (read-only `get`, Role in `weftplane-system`). ON by default — without it every sandbox infer denies policy-unavailable |
| `resources` | design-gate.md §9 baseline | Pod resources |
| `probes.livenessPath` | `/healthz` | Liveness probe path |
| `probes.readinessPath` | `/readyz` | Readiness probe path |

With `conditionWriter.enabled=true` the condition-writer ClusterRole is
bound by per-namespace RoleBindings. `conditionWriter.namespaces` unset or
`[]` defaults to the release namespace (deduplicated), so a default install
grants the Gate service account status-subresource writes there; a non-empty
list overrides the default, and `conditionWriter.clusterScoped=true` replaces
the RoleBindings with one ClusterRoleBinding for cluster-wide reach.

The chart ships the §5.1 `ValidatingWebhookConfiguration`
`weftplane-gate-policy.weftplane.io` (`failurePolicy: Fail`, owner
annotation `weftplane.io/webhook-owner: gate`) when `webhook.enabled` and
`enforced` are true. It matches `CREATE`/`UPDATE` on `agentreleases`,
`agentdefinitions`, and `mcpartifacts` in `agents.weftplane.io/v1alpha1`
and posts to `/admission` on the chart Service's dedicated webhook port
(`webhook.port`, default `9444`), with `sideEffects: NoneOnDryRun`
(dry-run admissions are evaluated, but Gate skips its writes). It is a
regular chart resource — Helm creates it with the release.
`failurePolicy: Fail` denies every matched write from the moment the VWC
exists, including while the Service has no endpoints (the apiserver's call
fails, which Fail turns into a denial), so a fresh install must not write
matched CRs before Gate is Ready. A deeper cut: upgrading an existing
9443-only release onto the dedicated 9444 webhook updates the VWC and
Service atomically with the chart apply, but old pods do not listen on
9444 yet — with `failurePolicy: Fail`, matched writes fail closed for the
short rollout window until new pods serve 9444. Plan the cutover and verify
the new pods listen on 9444 before resuming matched writes.

The dedicated webhook listener's TLS is self-contained in the chart (the
operator §7.2 pattern): the chart generates a CA (`webhook.caValidityDays`,
default 3650) and a leaf for the Service DNS names (`webhook.certValidityDays`,
default 825) into the `kubernetes.io/tls` Secret `webhook.certSecretName`
(default `<fullname>-webhook-cert`), pins the CA as the VWC `caBundle`, and
mounts the Secret into the Gate pod — `WEFTPLANE_GATE_WEBHOOK_TLS_CERT/KEY`
start the dedicated listener (`WEFTPLANE_GATE_WEBHOOK_ADDR`, default
`:9444`; only `POST /admission`, other paths 404). If the Secret is absent
it is auto-created; if present it is reused on every later render via
Helm's cluster `lookup`, so upgrades never rotate the CA. The pair is
**not auto-renewed** (the generated leaf/CA simply expire after
`certValidityDays`/`caValidityDays` unless rotated); `helm template`/`helm
lint` cannot look up the cluster and generate a fresh pair, so `caBundle`
is always non-empty. Manual rotation: delete the cert Secret and run
`helm upgrade`. Helm regenerates the pair, updates the VWC `caBundle` in
the same apply, and the pod-template `checksum/webhook-cert` annotation
rolls the Gate pods onto the new cert — no manual restart step. Two
operational notes: on a fresh install the checksum render and the resource
render each mint a fresh pair (lookup is empty), so the first later
`helm upgrade` performs one rolling restart to align the annotation with
the stored Secret (subsequent upgrades are stable); and during a manual
rotation the VWC `caBundle` switches to the new CA in the same apply while
old pods still present the old cert, so with `failurePolicy: Fail` expect
matched writes to be denied until the rollout completes — rotate in a
maintenance window. The 9443
listener and its platform-signed serving cert (`tls.secretName`) are
unchanged; the VWC no longer reads `ca.crt` from that secret. With the
dedicated webhook TLS active, the 9443 listener refuses cert-less
`POST /admission` (401): cert-less admission is served only on 9444, while
verified mTLS peers keep the 9443 path; `/healthz` and the other 9443
routes are unaffected. When `WEFTPLANE_GATE_WEBHOOK_TLS_CERT/KEY` are not
set, the legacy cert-less 9443 admission behaviour is preserved.

Both listeners cap `POST /admission` bodies at 4 MiB
(`http.MaxBytesReader`); an oversized body is denied fail-closed with an
AdmissionReview `allowed: false`, `status.code: 413`, and HTTP 200 (matching
the existing undecodable-review convention) and is never evaluated. The
webhook HTTPS server sets `ReadHeaderTimeout` 5s, `ReadTimeout` 30s,
`WriteTimeout` 30s, `IdleTimeout` 60s.

NetworkPolicy ingress sources are split by listener: port 9444 (dedicated
webhook, only when `webhook.enabled`) admits only `apiserverIngressCIDRs` /
`apiserverIngressAllowAny`; port 9443 admits only namespace peers
(`allowReleaseNamespace` plus `allowedPeerNamespaces`); ops port 8081 is
unchanged. CIDR lists are strictly validated at render (IPv4 octets
0–255/prefix 0–32; IPv6 hex groups with at most one `::` and prefix
0–128; no whitespace/zone); malformed entries fail the render, and any
`/0` catch-all is rejected unless the list's `allowAny` flag (`false` by
default) is `true`. `allowAny` flags and `webhook.enabled` must be
booleans. Empty lists render no rule (fail closed, never allow-all).
Set `webhook.enabled=false` only when admission is wired out-of-band;
`enforced=false` also suppresses the VWC (advisory standalone mode) and
prints a security warning in NOTES and at boot.

## Operations: HA, readiness, and metrics

- **Replicas / PDB / leader election.** The chart defaults to 2 replicas
  with a `PodDisruptionBudget` (`minAvailable: 1`). Every replica serves
  admission and the eval API; background controllers (approval sweep,
  event forwarder, anchor/verifier runner) run only on the holder of the
  `coordination.k8s.io/v1` Lease. The chart creates only the Lease RBAC
  (`get`/`create`/`update` on `leases` in the lease namespace; no Events,
  ConfigMaps, Namespaces, or Secrets) and sets `GATE_LEADER_ELECTION=on`
  with pod-name identity. Lease-round failures surface immediately on
  `gate_leader_election_healthy` (set to `0`) and
  `gate_leader_election_errors_total` (incremented); a successful round
  clears the health failure and sets the gauge back to `1`. The `/readyz`
  `leader-election` check is debounced: it fails only after 3 consecutive
  failed lease rounds or when lease rounds have failed past the renew
  deadline without a successful round, so a single transient failed round
  does not flip readiness.
- **HPA (T3).** Set `autoscaling.enabled=true` to scale on CPU
  utilization (`minReplicas: 2`, `maxReplicas: 10` by default) and
  optionally enable `autoscaling.admissionLatency.enabled` for a Pods
  metric on `gate_admission_duration_seconds` (requires a
  prometheus-adapter rule). While HPA is enabled the Deployment omits
  `spec.replicas`.
- **Probes.** `/healthz` is process liveness. `/readyz` returns 503 unless
  the datastore is reachable, the compiled policy set is loaded, the audit
  chain is writable, and (when leader election is enabled) leader-election
  lease rounds are healthy; Registry/Core are intentionally not readiness
  inputs (their outages deny admission with a cause instead of hiding the
  real signal).
- **Metrics.** `/metrics` on the ops port (8081) exposes the design §9
  `gate_*` series: `gate_admission_decisions_total{decision,eval_point,rule_id,reason}`,
  `gate_admission_duration_seconds`, `gate_input_staleness_seconds{source}`,
  `gate_policy_compile_errors_total`, `gate_policy_active_set_hash`,
  `gate_audit_chain_head_age`, `gate_approval_pending_count`,
  `gate_condition_write_lag_seconds` (latency of the most recently landed
  condition stamp write: GET plus status PUT and bounded retries — it is
  stamp-write latency, not end-to-end decision-to-condition lag),
  `gate_publish_state_cache_hit_ratio`,
  `gate_leader_election_healthy`, `gate_leader_election_errors_total`, plus
  enforcement/verification-failure gauges. Advisory and shadow decisions
  are labeled with `decision="would-<decision>"` (for example
  `would-allow`, `would-require-approval`, `would-deny`) so they stay
  distinguishable from binding outcomes. Store-error gauges
  (`gate_audit_chain_head_age`, `gate_approval_pending_count`) expose
  `NaN` instead of a misleading `0`, and a superseded
  `gate_policy_active_set_hash` series is removed rather than zeroed.
  Scrape `http://<fullname>.<namespace>.svc:8081/metrics`;
  `networkPolicy.opsIngressCIDRs` / `opsIngressAllowAny` control which
  sources reach it.
- **Database schema and upgrades.** Fresh default umbrella installs create
  schema `gate` owned by `wp_gate` with `CONNECT, CREATE` on the database
  and `USAGE, CREATE` on the schema, so Gate's idempotent startup DDL
  creates `gate.decisions`, `gate.approvals`, `gate.chain_state`, and
  `gate.audit_anchors` as `wp_gate`. For least-privilege, external, or
  pre-provisioned databases where `wp_gate` does not own those tables,
  apply the repository's idempotent admin migration
  `migrations/001_gate_schema.sql` manually before upgrading Gate. The
  chart does not run migrations and Gate's startup DDL never grants itself
  database/schema privileges. The migration applies the DDL and grants
  `CONNECT, CREATE` on the database, schema `USAGE, CREATE`,
  table `SELECT/INSERT/UPDATE/DELETE` on decisions/approvals,
  `SELECT/INSERT/UPDATE` on chain_state, `SELECT/INSERT` on
  audit_anchors, and sequence `USAGE, SELECT` to `gate_role` (default
  `wp_gate`). Use the umbrella admin-secret
  conventions: embedded `weftplane-postgres-auth` (`username` /
  `postgres-password`), external `externalDatabase.adminSecret`
  (`adminUsernameKey` / `adminPasswordKey`).
- **Alerts.** Unevaluated-deny spike, `gate_audit_chain_head_age > 26h`,
  condition-stamp write lag > 5s, approval backlog, VWC absent (pairs with
  Core's design-core.md §7.9 probe).

## Audit anchoring and verification

With `anchor.enabled=true`, the leader-elected runner publishes
`(head_hash, head_length)` on `anchor.interval` (default every 24h) to an
append-only sink and stores the receipt in `gate.audit_anchors`. Configure
either an HTTPS sink (`anchor.sink.url`, optional bearer token via
`anchor.sink.tokenSecretName`) or the local file sink
(`anchor.sink.filePath`). The file sink mounts
`anchor.persistence.existingClaim` when set; otherwise it uses an
`emptyDir` (non-durable across pod reschedule — supply a PVC or HTTPS sink
for production). For a PVC, the pod sets `fsGroup: anchor.persistence.fsGroup`
(default `65532`) so the distroless UID can write; set it to the volume's
provisioned group or `0` to leave it unset. The same runner performs hourly tail verification
(`verifier.tailInterval`/`tailSize`) and a weekly full scan
(`verifier.fullInterval`). Failures emit
`io.weftplane.audit.verification_failed`; anchor freshness is bounded by
`anchor.interval + anchor.grace` (default 24h + 2h = 26h, matching
`gate_audit_chain_head_age > 26h`; grace capped at 24h), after which
admission fails closed until a fresh anchor verifies. `GET /v1/audit/anchors` on the mTLS surface returns
stored anchors verified on read.

## Retention

The default retention is `retention.months: 24`; the chart does **not**
schedule deletion (design §4.2 requires an explicit, audited operator
action). Run the bundled tool from a Gate pod, which already has
`GATE_POSTGRES_URL` (and `GATE_CORE_URL` when configured) in its
environment:

```sh
# Dry run (default): count what would be pruned before <RFC3339 cutoff>
kubectl -n weftplane-system exec deploy/weftplane-gate -- \
  /weftplane-gate-retention --months 24 --before 2024-12-01T00:00:00Z

# Apply: delete decisions/approvals older than the cutoff and emit an
# audited io.weftplane.audit.retention_pruned event to Core
kubectl -n weftplane-system exec deploy/weftplane-gate -- \
  /weftplane-gate-retention --months 24 --before 2024-12-01T00:00:00Z --apply
```

`--before` must be an RFC3339 cutoff in the past (future cutoffs are
rejected) and defaults to `now - months`; `GATE_POSTGRES_URL` is required for
both modes and `GATE_CORE_URL` is required with `--apply` so the
`io.weftplane.audit.retention_pruned` event can be delivered to Core. If
event delivery fails after the prune, the command exits non-zero and
reports the pruned counts alongside the delivery error — treat that as an
audit incident requiring Core to reconcile the missing event.
