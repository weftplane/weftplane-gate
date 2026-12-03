// Package verify implements Gate-local signature verification
// (docs/design-gate.md §5.8): independent cosign verification against
// Gate's own bundled roots at admission time. Registry-recorded cosign
// status is corroborating evidence, never authority.
//
// The bundle/DSSE/tlog primitives are ported from weftplane-registry's
// internal/verify so Gate verifies exactly the
// artifact shapes the Registry ships (§7.1 referrer-tag bundles). The
// independence that matters is trust anchors and execution — Gate verifies
// with its own roots on its own path — not divergent implementations.
package verify
