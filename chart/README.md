# weftplane-gate chart

Helm chart for Weftplane Gate
([repo](https://github.com/weftplane/weftplane-gate)).

## Install

```sh
helm install weftplane-gate ./chart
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
than a generic CEL setup.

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
| `replicaCount` | `1` | Deployment replicas |
| `image.repository` | `ghcr.io/weftplane/weftplane-gate` | Container image |
| `image.tag` | `""` (chart `appVersion`) | Image tag |
| `image.pullPolicy` | `IfNotPresent` | Image pull policy |
| `imagePullSecrets` | `[]` | Pull secrets for private registries |
| `opsPort` | `8081` | Ops port (`/healthz`, `/readyz`) |
| `admissionPort` | `9443` | Admission webhook + eval API + decision reads |
| `service.opsPort` / `service.admissionPort` | `8081` / `9443` | Service ports |
| `tls.secretName` | `""` | Secret with `tls.crt`/`tls.key` terminating 9443, plus `ca.crt` copied into the VWC `caBundle`; empty = plaintext (dev only, logged) and no VWC is rendered |
| `tls.clientCAKey` | `""` | CA-bundle key in `tls.secretName` enabling client mTLS. **Without it the gate refuses to serve eval/audit/approvals on 9443** (only the cert-less webhook + `/healthz` answer) |
| `webhook.enabled` | `true` | §5.1 `ValidatingWebhookConfiguration` (also requires `tls.secretName`). Matches CREATE/UPDATE on `agentreleases`, `agentdefinitions`, `mcpartifacts`; `failurePolicy: Fail`; owner annotation `weftplane.io/webhook-owner: gate`. Set `false` only when admission is wired out-of-band |
| `postgres.existingSecret` / `postgres.secretKey` | `""` / `url` | Secret carrying the credential-bearing DSN (the only DSN source — no plaintext value is rendered) |
| `networkPolicy.*` | `enabled: true` | Default-deny NetworkPolicy: 9443 from kube-apiserver + mTLS peers (release namespace / `allowedPeerNamespaces`), 8081 probes; pin `apiserverIngressCIDR`/`allowEgressCIDR` per cluster |
| `networkPolicy.registryPodPorts` | `[5000, 8080]` | Registry **pod** ports (policies match post-DNAT, so ClusterIP calls surface the backing pod's port, not 443) — a missing port makes `Record()` fail-closed-deny |
| `networkPolicy.apiserverPodPorts` | `[6443]` | kube-apiserver pod port — the default/kubernetes endpoint surfaces `nodeIP:6443` after DNAT; without it the namespace-class source and condition writer blackhole |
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
| `conditionWriter.namespaces` | `[]` | Namespaces granted the status-subresource writes via per-namespace RoleBindings; a park outside them is a logged missed stamp |
| `conditionWriter.clusterScoped` | `false` | Swap the per-namespace RoleBindings for one ClusterRoleBinding (covers namespaces no static list can name, e.g. operator-materialized `wp-sbx-*`) |
| `namespaceClass.enabled` | `false` | Namespace-class source: read the live Namespace object so admissions in `weftplane.io/sandbox=true` namespaces evaluate under a sandbox context. OFF leaves the class unresolved (approval requirements stay enforced) |
| `sandboxRuns.enabled` | `true` | Run-lease resolution: the run-lease policy key (`run:<runId>`, judge form `run:<runId>/grader:<gid>`) resolves through the run's write-once SandboxRun CR (read-only `get`, Role in `weftplane-system`). ON by default — without it every sandbox infer denies policy-unavailable |
| `resources` | design-gate.md §9 baseline | Pod resources |
| `probes.livenessPath` | `/healthz` | Liveness probe path |
| `probes.readinessPath` | `/readyz` | Readiness probe path |

The chart ships the §5.1 `ValidatingWebhookConfiguration`
`weftplane-gate-policy.weftplane.io` (`failurePolicy: Fail`, owner
annotation `weftplane.io/webhook-owner: gate`) when `webhook.enabled` is
true **and** `tls.secretName` is set. It matches `CREATE`/`UPDATE` on
`agentreleases`, `agentdefinitions`, and `mcpartifacts` in
`agents.weftplane.io/v1alpha1` and posts to `/admission` on the chart
Service's admission port, with `sideEffects: NoneOnDryRun` (dry-run
admissions are evaluated, but Gate skips its writes). Unlike the 1.0.1
operator hook Job, it is a regular chart resource — Helm creates it with
the release. `failurePolicy: Fail` denies every matched write from the
moment the VWC exists, including while the Service has no endpoints
(the apiserver's call fails, which Fail turns into a denial), so a fresh
install must not write matched CRs before Gate is Ready and an upgrade
keeps the old pod serving throughout.

`caBundle` is copied from `ca.crt` in `tls.secretName` via Helm's cluster
lookup. Provision that secret **before** install with the same CA that
signs the serving cert; `helm template`/`helm lint` cannot look up a
secret and render an empty `caBundle`, which would deny every matched
write fail-closed. Set `webhook.enabled=false` only when admission is
wired out-of-band.
