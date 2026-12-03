// Package policy implements the policy evaluation core (docs/design-gate.md
// §5.2, §5.3): the lite CEL built-in set (gate.weftplane.io/v1), the
// non-disableable baseline invariants, and the binding combinator
// (deny > require-approval > allow > default-deny).
//
// Evaluation context is per-request (§5.3): the lite built-ins are declared
// as late-bound zero/low-arity functions whose implementations close over
// the resolved Inputs — rule programs compile once per active set and bind
// state per evaluation.
package policy
