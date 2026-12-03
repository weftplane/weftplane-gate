# weftplane-gate chart

Helm chart for Weftplane Gate
([repo](https://github.com/weftplane/weftplane-gate)).

## Install

```sh
helm install weftplane-gate ./chart
```

## Values

| Key | Default | Description |
|---|---|---|
| `replicaCount` | `1` | Deployment replicas |
| `image.repository` | `ghcr.io/weftplane/weftplane-gate` | Container image |
| `image.tag` | `""` (chart `appVersion`) | Image tag |
| `opsPort` | `8081` | Ops port (`/healthz`, `/readyz`) |
| `admissionPort` | `9443` | Admission webhook + eval API + decision reads |
| `service.opsPort` / `service.admissionPort` | `8081` / `9443` | Service ports |
| `tls.secretName` | `""` | Secret with `tls.crt`/`tls.key` terminating 9443; empty = plaintext (dev only, logged) |
| `tls.clientCAKey` | `""` | CA-bundle key in `tls.secretName` enabling client mTLS. **Without it the gate refuses to serve eval/audit/approvals on 9443** (only the cert-less webhook + `/healthz` answer) |
| `postgres.existingSecret` / `postgres.secretKey` | `""` / `url` | Secret carrying the credential-bearing DSN (the only DSN source — no plaintext value is rendered) |
| `networkPolicy.*` | `enabled: true` | Default-deny NetworkPolicy: 9443 from kube-apiserver + mTLS peers (release namespace / `allowedPeerNamespaces`), 8081 probes; pin `apiserverIngressCIDR`/`allowEgressCIDR` per cluster |
| `gateServiceAccount` | gate SA in `weftplane-system` | Gate's own SA identity string (self-write short-circuit, §5.1) |
| `policyPacksFile` | `""` | Path to policy-packs JSON inside the image |
| `roots.keyringFile` / `rekorFile` / `fulcioFile` | `""` | PEM paths for Gate-local verification roots |
| `roots.existingSecret` | `""` | Secret mounted at `/etc/weftplane-gate/roots` |
| `roots.ociBackend` | `""` | OCI registry for digest pulls (e.g. `https://ghcr.io`) |
| `resources` | design-gate.md §9 baseline | Pod resources |
| `probes.livenessPath` | `/healthz` | Liveness probe path |
| `probes.readinessPath` | `/readyz` | Readiness probe path |

The `ValidatingWebhookConfiguration` (`failurePolicy: Fail`,
`weftplane.io/webhook-owner: gate`, install-after-Available ordering)
follows the ordering contract in design-gate.md §5.1/§9 — provision
`tls.secretName` with the same CA the VWC pins as `caBundle`.
