package policy

import (
	"fmt"
	"time"
)

// Approver is one required approver in a rule's approval spec (§5.6).
// v0.x packs use USER refs only: the group
// expansion path (decide-time Core IAM membership) is not served in v0.x,
// so a group ref would compile a rule no one can ever satisfy — it is a
// compile error, not a silent refuse-at-decide.
type Approver struct {
	Type string `json:"type"` // "user" (v0.x; "group" rejected at compile)
	ID   string `json:"id"`
}

// ApprovalSpec is a require-approval rule's approval window (§5.6, §4.1
// required_approvers). Compile-validated: an unbounded or unsatisfiable
// window is a pack error, never a runtime surprise.
type ApprovalSpec struct {
	Approvers         []Approver `json:"approvers"`
	ApprovalsRequired int        `json:"approvalsRequired"`
	// Expiry is a Go duration string bounded 1h–7d (§5.6 invariant 3);
	// empty takes the 24h default.
	Expiry string `json:"expiry,omitempty"`
}

const (
	// DefaultApprovalExpiry is §5.6's default window (invariant 3).
	DefaultApprovalExpiry = 24 * time.Hour
	// MinApprovalExpiry / MaxApprovalExpiry bound the rule-specified
	// timeout (invariant 3: rule-specified, bounded 1h–7d).
	MinApprovalExpiry = time.Hour
	MaxApprovalExpiry = 7 * 24 * time.Hour
)

// validate checks the spec at compile time: at least one approver,
// well-formed refs, a satisfiable quorum (approvalsRequired > len(approvers)
// could never be met), and a bounded expiry. Mutates defaults in place the
// way CompilePacks treats severity.
func (a *ApprovalSpec) validate() error {
	if a == nil {
		return fmt.Errorf("approval spec: require-approval rules must carry one")
	}
	if len(a.Approvers) == 0 {
		return fmt.Errorf("approval spec: at least one required approver")
	}
	for _, ap := range a.Approvers {
		// v0.x: user refs only. A group ref cannot be
		// satisfied (Core IAM group expansion is not served in v0.x), so
		// it fails the pack at compile time with the reason, rather than
		// silently refusing every decide later.
		if ap.Type != "user" {
			return fmt.Errorf("approval spec: approver type %q invalid — v0.x packs use user refs only (group refs need Core IAM expansion, not served in v0.x)", ap.Type)
		}
		if ap.ID == "" {
			return fmt.Errorf("approval spec: approver %q carries an empty id", ap.Type)
		}
	}
	if a.ApprovalsRequired == 0 {
		a.ApprovalsRequired = 1
	}
	if a.ApprovalsRequired < 1 {
		return fmt.Errorf("approval spec: approvalsRequired %d invalid", a.ApprovalsRequired)
	}
	if a.ApprovalsRequired > len(a.Approvers) {
		return fmt.Errorf("approval spec: approvalsRequired %d exceeds the %d required approvers (quorum could never be met)", a.ApprovalsRequired, len(a.Approvers))
	}
	if _, err := a.ExpiryDuration(); err != nil {
		return err
	}
	return nil
}

// ExpiryDuration resolves the rule's window against the §5.6 bounds.
func (a *ApprovalSpec) ExpiryDuration() (time.Duration, error) {
	if a.Expiry == "" {
		return DefaultApprovalExpiry, nil
	}
	d, err := time.ParseDuration(a.Expiry)
	if err != nil {
		return 0, fmt.Errorf("approval spec: expiry %q is not a duration", a.Expiry)
	}
	if d < MinApprovalExpiry || d > MaxApprovalExpiry {
		return 0, fmt.Errorf("approval spec: expiry %s outside the bounded 1h-7d window (invariant 3)", a.Expiry)
	}
	return d, nil
}

// approvalGeneric renders the spec into canonicalize-compatible JSON types
// (nil stays nil) for the rule-set pin.
func approvalGeneric(a *ApprovalSpec) any {
	if a == nil {
		return nil
	}
	approvals := make([]any, 0, len(a.Approvers))
	for _, ap := range a.Approvers {
		approvals = append(approvals, map[string]any{"type": ap.Type, "id": ap.ID})
	}
	return map[string]any{
		"approvers":         approvals,
		"approvalsRequired": a.ApprovalsRequired,
		"expiry":            a.Expiry,
	}
}
