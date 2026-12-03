package runtimepolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// CompileInput is what one ALLOW verdict contributes to a document: the
// release identity, its CR-observed artifact pin, and the eval-result
// linkage (§5.9: decisionId + policySetHash ride in the document).
type CompileInput struct {
	// SubjectKind is the release kind — v1.x compiles AgentRelease only
	// (the Gateway's model is release-keyed); other kinds are refused.
	SubjectKind string
	Namespace   string
	Name        string
	// ArtifactPin is the CR-observed artifact pin (the specDigest() probe
	// identity), NOT the approval-binding ObjectSpecDigest.
	ArtifactPin string
	// PolicySetHash is "sha256:<hex>" of the active policy set that
	// authorized the compile.
	PolicySetHash string
	// DecisionID is the source ALLOW decision that minted this version.
	DecisionID string
	// Workspace is the pre-resolved attribution (gateway.leases
	// workspace_id): the eval's already-resolved Core identity on the
	// allow path, the decision row's workspace_id on the boot path. No
	// new cross-service call sources it. Empty = unknown — the field is
	// OMITTED and the gateway's refresh fails closed at attribution.
	Workspace string
}

// Document is the v0.x compiled wfpolicy/v1 document: MAXIMALLY
// RESTRICTIVE. No CRD-side structured source exists for the routing
// fields, so every allowlist is empty (deny per the Gateway's own
// semantics), routing has no candidates
// (the Gateway's no-candidate deny), and the budget is unconfigured with
// the only enforced action, reject. A zero cap means "not configured at
// this scope" in the Gateway's budget semantics — the deny-all is carried
// by routing + allowlists, never by the zero. Structured sources are the
// next content work.
func Compile(in CompileInput) ([]byte, error) {
	if in.SubjectKind != "AgentRelease" {
		return nil, fmt.Errorf("runtimepolicy: v1 documents compile for AgentRelease only, got %q", in.SubjectKind)
	}
	if in.ArtifactPin == "" {
		return nil, fmt.Errorf("runtimepolicy: artifact pin required")
	}
	if in.PolicySetHash == "" || in.DecisionID == "" {
		return nil, fmt.Errorf("runtimepolicy: policySetHash and decisionId required")
	}
	// Assembled as data — the typed shape is the Gateway's
	// internal/policy.Document; Gate compiles bytes and never interprets
	// them. Empty allowlists are EXPLICIT so the deny-all semantics are
	// load-bearing in the golden pin, not just byte-stability.
	doc := map[string]any{
		"schema":        Schema,
		"releaseRef":    in.Namespace + "/" + in.Name,
		"releaseDigest": in.ArtifactPin,
		"routing": map[string]any{
			"mode": "gateway",
		},
		"constraints": map[string]any{
			"modelAllowlist": []any{},
		},
		"budget": map[string]any{
			"perRunMaxTokens": 0,
			"action":          "reject",
		},
		"telemetry": map[string]any{
			"bodyCapture": false,
		},
		"mcpEgress": map[string]any{
			"allowlist": []any{},
		},
		"a2a": map[string]any{
			"maxHops": 2,
			"peers":   []any{},
		},
		"policySetHash": in.PolicySetHash,
		"decisionId":    in.DecisionID,
	}
	// Attribution is optional by ruling: present only when the eval path
	// knows it, so an unknown workspace can never render as a misleading
	// empty string the gateway might bind.
	if in.Workspace != "" {
		doc["workspace_id"] = in.Workspace
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("runtimepolicy: compile: %w", err)
	}
	return b, nil
}

// SandboxInput is the sandbox-class compile input (§5.10 studio data
// path): the run's inline definition materialized as an AgentDefinition
// in a sandbox-class namespace, keyed by the definition digest the
// SandboxRun carried (spec.definitionDigest — the value the studio's
// leases present as wfp:digest).
type SandboxInput struct {
	Namespace string
	Name      string
	// Digest is the run's definition digest, carried to Gate on the
	// materialized definition CR's sandbox-digest annotation. It is NOT
	// a pin: the digestless-definition baseline exemption is untouched.
	Digest string
	// Provider and Model come from the definition's modelProfile
	// (Provider is "Gateway" under D10 — the sandbox routes through the
	// Gateway, and the upstream resolution is the Gateway's own).
	Provider string
	Model    string
	// PolicySetHash and DecisionID as Compile.
	PolicySetHash string
	DecisionID    string
}

// CompileSandbox mints the sandbox-class document. The definition's
// enforcement surface IS its bytes (the digest is their sha256), so one
// digest always compiles the same model allowlist; the D10 posture is
// load-bearing: routing carries the modelProfile verbatim and a
// single-model allowlist, MCP egress stays default-deny (the
// definition's ToolRef names a same-namespace artifact with no
// resolvable pin in a sandbox namespace, so no MCPTarget can be
// expressed honestly), and the budget is unconfigured at document
// scope (zero = not configured; per-run caps live in the Gateway's
// budget registry — a document shared by runs of one definition must
// not carry one run's cap). No workspace_id is minted: the same
// definition may run in many workspaces and the last-wins install must
// never carry a possibly-wrong identity — attribution stays with the
// lease. Refuses rather than minting a document that would silently
// deny the run (empty digest/model/provider) or drift from the §5.9
// linkage (empty policySetHash/decisionId).
func CompileSandbox(in SandboxInput) ([]byte, error) {
	if in.Digest == "" {
		return nil, fmt.Errorf("runtimepolicy: sandbox digest required")
	}
	if in.Model == "" || in.Provider == "" {
		return nil, fmt.Errorf("runtimepolicy: sandbox definition carries no model profile; refusing a deny-all document")
	}
	if in.PolicySetHash == "" || in.DecisionID == "" {
		return nil, fmt.Errorf("runtimepolicy: policySetHash and decisionId required")
	}
	doc := map[string]any{
		"schema":        Schema,
		"releaseRef":    in.Namespace + "/" + in.Name,
		"releaseDigest": in.Digest,
		"routing": map[string]any{
			"mode": "gateway",
			"primary": map[string]any{
				"provider": in.Provider,
				"model":    in.Model,
			},
		},
		"constraints": map[string]any{
			"modelAllowlist": []any{in.Model},
		},
		"budget": map[string]any{
			"perRunMaxTokens": 0,
			"action":          "reject",
		},
		"telemetry": map[string]any{
			"bodyCapture": false,
		},
		"mcpEgress": map[string]any{
			"allowlist": []any{},
		},
		"a2a": map[string]any{
			"maxHops": 2,
			"peers":   []any{},
		},
		"policySetHash": in.PolicySetHash,
		"decisionId":    in.DecisionID,
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("runtimepolicy: compile sandbox: %w", err)
	}
	return b, nil
}

// DocumentDigest names a compiled document version (the compile-audit
// evidence + the per-version dedup key): sha256 of the exact bytes served.
func DocumentDigest(doc []byte) string {
	sum := sha256.Sum256(doc)
	return "sha256:" + hex.EncodeToString(sum[:])
}
