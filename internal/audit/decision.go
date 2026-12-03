// Package audit implements the Gate decision record store (design-gate.md
// §4, §5.5): write-ahead hash-chained decisions with an embedded store for
// the T0 topology (§3.2). The Postgres `gate` schema arrives with the
// Core-wiring wave; the chain semantics are identical.
package audit

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Eval points (§4.1 eval_point check constraint).
const (
	EvalPublish             = "publish"
	EvalPromotion           = "promotion"
	EvalDeployAdmission     = "deploy-admission"
	EvalDeployPrecheck      = "deploy-precheck"
	EvalFleetPreflight      = "fleet-preflight"
	EvalRuntimeDistribution = "runtime-distribution"
	// EvalApproval rows are the §5.6 approval-transition events (Gate may
	// extend the set) — one per decided/expired/voided
	// approval; the request itself is the require-approval decision row.
	EvalApproval = "approval"
)

// Decisions (§4.1 decision check constraint).
const (
	DecisionAllow           = "allow"
	DecisionDeny            = "deny"
	DecisionRequireApproval = "require-approval"
)

// Reasons (§4.1 reason comment).
const (
	ReasonPolicyDeny       = "policy-deny"
	ReasonFailClosedInputs = "fail-closed-inputs"
	ReasonFailClosedError  = "fail-closed-error"
	ReasonFailClosedAudit  = "fail-closed-audit"
	ReasonApprovalPending  = "approval-pending"
	ReasonApproved         = "approved"
	ReasonBaseline         = "baseline"
	// Approval-transition reasons (§5.6 invariant 5).
	ReasonApprovalDecided = "approval-decided"
	ReasonApprovalExpired = "approval-expired"
	ReasonApprovalVoid    = "approval-void"
	// Runtime-policy distribution rows (§5.9): one per
	// compiled document version, carrying the source decision linkage.
	ReasonPolicyCompiled = "policy-compiled"
)

// Outcomes (§4.1 outcome check constraint) — completion columns, excluded
// from the hash (§4.2).
const (
	OutcomePending = "pending"
	OutcomeApplied = "applied"
	OutcomeVoid    = "void"
)

var evalPoints = map[string]bool{
	EvalPublish: true, EvalPromotion: true, EvalDeployAdmission: true,
	EvalDeployPrecheck: true, EvalFleetPreflight: true, EvalRuntimeDistribution: true,
	EvalApproval: true,
}

var decisions = map[string]bool{
	DecisionAllow: true, DecisionDeny: true, DecisionRequireApproval: true,
}

var reasons = map[string]bool{
	ReasonPolicyDeny: true, ReasonFailClosedInputs: true, ReasonFailClosedError: true,
	ReasonFailClosedAudit: true, ReasonApprovalPending: true, ReasonApproved: true,
	ReasonBaseline: true, ReasonApprovalDecided: true, ReasonApprovalExpired: true,
	ReasonApprovalVoid: true, ReasonPolicyCompiled: true,
}

// Decision is one evaluation record — the in-memory image of a gate.decisions
// row (§4.1). Evidence is a canonical-JSON object (integers only; see
// Canonicalize).
type Decision struct {
	ID             string
	Time           time.Time
	EvalPoint      string
	Advisory       bool
	Decision       string
	WouldDecision  string
	RuleIDs        []string
	PolicyIDs      []string
	PolicySetHash  []byte
	Severity       string
	RequestID      string
	SubjectKind    string
	SubjectNS      string
	SubjectName    string
	ArtifactDigest string
	WorkspaceID    string
	PrincipalID    string
	Evidence       []byte
	Reason         string
	PrevHash       []byte
	EntryHash      []byte
	Outcome        string
	CompletedAt    *time.Time
	VoidReason     string
}

// Validate checks the enum columns and the fields the chain hashes. The
// caller sets ID/Time via the store if unset; everything else must be
// well-formed before append (a malformed decision fails closed).
func (d *Decision) Validate() error {
	if !evalPoints[d.EvalPoint] {
		return fmt.Errorf("audit: invalid eval_point %q", d.EvalPoint)
	}
	if !decisions[d.Decision] {
		return fmt.Errorf("audit: invalid decision %q", d.Decision)
	}
	if d.WouldDecision != "" && !decisions[d.WouldDecision] {
		return fmt.Errorf("audit: invalid would_decision %q", d.WouldDecision)
	}
	if !reasons[d.Reason] {
		return fmt.Errorf("audit: invalid reason %q", d.Reason)
	}
	if len(d.PolicySetHash) == 0 {
		return errors.New("audit: policy_set_hash required")
	}
	if d.RequestID == "" {
		return errors.New("audit: request_id required")
	}
	if _, err := CanonicalEvidence(d.Evidence); err != nil {
		return err
	}
	return nil
}

// SandboxClass reports whether the row's evidence stamps the OQ-studio-10
// sandbox namespace class — the class of allow the §5.9 compile-at-allow
// hook never fires on, so the boot re-derivation must exclude it (F-1).
func (d *Decision) SandboxClass() bool {
	var ev struct {
		NamespaceClass string `json:"namespaceClass"`
	}
	return json.Unmarshal(d.Evidence, &ev) == nil && ev.NamespaceClass == "sandbox"
}

// Projection is the canonical C5 decision object (§5.5) rendered for Core's
// audit and the read API.
type Projection struct {
	DecisionID     string          `json:"decisionId"`
	Time           string          `json:"time"`
	EvalPoint      string          `json:"evalPoint"`
	Advisory       bool            `json:"advisory"`
	Decision       string          `json:"decision"`
	WouldDecision  string          `json:"wouldDecision,omitempty"`
	RuleIDs        []string        `json:"ruleIds"`
	PolicySetHash  string          `json:"policySetHash"`
	Severity       string          `json:"severity,omitempty"`
	RequestID      string          `json:"requestId"`
	Subject        Subject         `json:"subject"`
	ArtifactDigest string          `json:"artifactDigest,omitempty"`
	Workspace      string          `json:"workspace,omitempty"`
	Principal      string          `json:"principal,omitempty"`
	Evidence       json.RawMessage `json:"evidence"`
	Reason         string          `json:"reason"`
	EntryHash      string          `json:"entryHash"`
	PrevHash       string          `json:"prevHash"`
}

// Subject names the evaluated object (§5.5 subject).
type Subject struct {
	Kind      string `json:"kind,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
}

// Project renders the §5.5 projection. Hashes are lowercase hex.
func (d *Decision) Project() Projection {
	if d.RuleIDs == nil {
		d.RuleIDs = []string{}
	}
	return Projection{
		DecisionID:     d.ID,
		Time:           d.Time.UTC().Format(time.RFC3339Nano),
		EvalPoint:      d.EvalPoint,
		Advisory:       d.Advisory,
		Decision:       d.Decision,
		WouldDecision:  d.WouldDecision,
		RuleIDs:        d.RuleIDs,
		PolicySetHash:  "sha256:" + hex.EncodeToString(d.PolicySetHash),
		Severity:       d.Severity,
		RequestID:      d.RequestID,
		Subject:        Subject{Kind: d.SubjectKind, Namespace: d.SubjectNS, Name: d.SubjectName},
		ArtifactDigest: d.ArtifactDigest,
		Workspace:      d.WorkspaceID,
		Principal:      d.PrincipalID,
		Evidence:       d.Evidence,
		Reason:         d.Reason,
		EntryHash:      "sha256:" + hex.EncodeToString(d.EntryHash),
		PrevHash:       "sha256:" + hex.EncodeToString(d.PrevHash),
	}
}
