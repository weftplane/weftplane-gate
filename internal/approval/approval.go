// Package approval implements the C6 approval workflow domain
// (docs/design-gate.md §5.6, schema §4.1 gate.approvals): a require-approval
// policy pauses a deploy, a human approver unblocks it, and every
// transition is auditable. The wire surface (ConnectRPC on 9443, Core
// proxy) and the admission binding both sit on this state machine.
package approval

import (
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/weftplane/weftplane-gate/internal/audit"
)

// Status is the gate.approvals state vocabulary (§4.1 check constraint).
type Status string

const (
	StatusPending  Status = "pending"
	StatusApproved Status = "approved"
	StatusDenied   Status = "denied"
	StatusExpired  Status = "expired"
	StatusVoid     Status = "void"
)

// Decision is the DecideApproval verb (§5.6).
type Decision string

const (
	DecisionApprove Decision = "approve"
	DecisionDeny    Decision = "deny"
)

// ApproverRef names one required approver: a user or a group (§5.6 group
// semantics — expansion happens at decide time against Core IAM).
type ApproverRef struct {
	Type string `json:"type"` // "user" | "group"
	ID   string `json:"id"`
}

// DecisionRecord is one recorded decision. Quorum
// (approvalsRequired > 1) counts distinct principals; §4.1's single
// decided_by column maps to the final record.
type DecisionRecord struct {
	By        string    `json:"by"`
	At        time.Time `json:"at"`
	Decision  Decision  `json:"decision"`
	Note      string    `json:"note,omitempty"`
	ViaGroups []string  `json:"viaGroups,omitempty"`
}

// Approval mirrors §4.1 gate.approvals. ChangeDigest is the canonical-JSON
// sha256 of the object as evaluated — the binding that makes a moved
// generation superseded (invariant 1). Object is the snapshotted object as
// evaluated (§5.6 GetApproval; never contains secret values).
type Approval struct {
	ID                string        `json:"id"`
	DecisionID        string        `json:"decisionId"`
	ChangeDigest      string        `json:"changeDigest"`
	SubjectKind       string        `json:"subjectKind"`
	SubjectNS         string        `json:"subjectNs"`
	SubjectName       string        `json:"subjectName"`
	Workspace         string        `json:"workspace,omitempty"`
	RequestedBy       string        `json:"requestedBy"`
	RequiredApprovers []ApproverRef `json:"requiredApprovers"`
	// RuleIDs are the verdict's rule ids that produced this binding — the
	// original rule ID the satisfied-consult carries as condition evidence
	// (§6.4: the flip names what unblocked it).
	RuleIDs           []string         `json:"ruleIds,omitempty"`
	ApprovalsRequired int              `json:"approvalsRequired"`
	Status            Status           `json:"status"`
	ExpiresAt         time.Time        `json:"expiresAt"`
	DecidedBy         string           `json:"decidedBy,omitempty"`
	DecidedAt         *time.Time       `json:"decidedAt,omitempty"`
	Note              string           `json:"note,omitempty"`
	VoidReason        string           `json:"voidReason,omitempty"`
	Decisions         []DecisionRecord `json:"decisions,omitempty"`
	CreatedAt         time.Time        `json:"createdAt"`
	Object            json.RawMessage  `json:"object,omitempty"`
}

// Storer is the approval persistence surface: the §4.1 state machine's
// declared CAS transitions plus its reads. The memory Store is the
// reference semantics; the pgstore backend reproduces them exactly
// (contract-tested against both). Errors are durable-backend failures —
// callers refuse fail-closed with ErrUnavailable, never with a stale
// allow. Seed exists only on the memory store (test seam).
type Storer interface {
	Create(a *Approval) (*Approval, error)
	Get(id string) (Approval, bool, error)
	List() ([]Approval, error)
	BySubject(kind, ns, name string) ([]Approval, error)
	VoidPending(id, reason string) (Approval, bool, error)
	ExpirePending(id string, now time.Time) (Approval, bool, error)
	RecordDecision(id, guardDigest string, now time.Time, rec DecisionRecord) (Approval, Flip, error)
}

// Store is the in-memory approval store (the §4.1 Postgres table is the
// production backend; the interface does not move).
type Store struct {
	mu   sync.RWMutex
	byID map[string]*Approval
}

// NewStore returns an empty store.
func NewStore() *Store { return &Store{byID: map[string]*Approval{}} }

// Create inserts a pending approval, assigning its ID. The record is
// copied into the store — the caller's pointer never aliases live state
// (review F1). A pending approval already bound to the same
// (subject, change_digest) generation reuses the first binder's row —
// the memory mirror of pg's partial unique index (first-binder-wins),
// so a racing Observe never stacks a twin in either backend.
// Admission-path only: the decision id, change digest, and requested-by
// come from the trusted evaluation context, never from wire callers.
func (s *Store) Create(a *Approval) (*Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.byID {
		// Dedupe only a window the caller would have reused: a pending row
		// under a re-shaped window (different quorum or approver set) must
		// not be bound by a caller expecting the new rule's approvers.
		if existing.Status == StatusPending &&
			existing.SubjectKind == a.SubjectKind && existing.SubjectNS == a.SubjectNS &&
			existing.SubjectName == a.SubjectName && existing.ChangeDigest == a.ChangeDigest &&
			existing.ApprovalsRequired == a.ApprovalsRequired &&
			sameApprovers(existing.RequiredApprovers, a.RequiredApprovers) {
			e := *existing
			return &e, nil
		}
	}
	a.ID = audit.NewUUIDv7()
	a.Status = StatusPending
	a.CreatedAt = time.Now().UTC()
	c := *a
	s.byID[a.ID] = &c
	return a, nil
}

// Get returns a copy of the approval.
func (s *Store) Get(id string) (Approval, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.byID[id]
	if !ok {
		return Approval{}, false, nil
	}
	return *a, true, nil
}

// List returns every approval (unsorted; callers filter/paginate).
func (s *Store) List() ([]Approval, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Approval, 0, len(s.byID))
	for _, a := range s.byID {
		out = append(out, *a)
	}
	return out, nil
}

// BySubject returns the approvals for one subject (kind/ns/name).
func (s *Store) BySubject(kind, ns, name string) ([]Approval, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Approval
	for _, a := range s.byID {
		if a.SubjectKind == kind && a.SubjectNS == ns && a.SubjectName == name {
			out = append(out, *a)
		}
	}
	return out, nil
}

// Seed overwrites a record wholesale (test seam on the concrete memory
// store; the Service drives only the declared CAS transitions, and the
// §4.1 Postgres backend has no counterpart — seeds go through Observe).
func (s *Store) Seed(a Approval) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := a
	s.byID[a.ID] = &c
}

// Flip reports whether a refused decide round mutated state — an
// invariant-3 expiry or invariant-1 supersede void. Admission writes
// invariant-5 flip-rows only for real flips: a repeated decide against an
// already-flipped approval observes the refusal but never duplicates the
// row (review INFO).
type Flip int

const (
	FlipNone Flip = iota
	FlipExpired
	FlipSuperseded
)

// VoidPending flips one pending approval to void (§6.4 supersede).
// flipped is false when the approval resolved before the CAS landed —
// a racing decide wins and the stale approval stays as it resolved.
func (s *Store) VoidPending(id, reason string) (Approval, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.byID[id]
	if !ok || a.Status != StatusPending {
		return Approval{}, false, nil
	}
	a.Status = StatusVoid
	a.VoidReason = reason
	return *a, true, nil
}

// ExpirePending flips one pending approval past its expiry to expired
// (invariant 3: timeout is a deny, never a silent pass). flipped is false
// when the approval resolved first or is not yet past expiry — a decide
// racing the sweep wins.
func (s *Store) ExpirePending(id string, now time.Time) (Approval, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.byID[id]
	if !ok || a.Status != StatusPending || !now.After(a.ExpiresAt) {
		return Approval{}, false, nil
	}
	a.Status = StatusExpired
	return *a, true, nil
}

// RecordDecision is one serialized decide round: the guards re-assert
// under the store lock — pending status, the supersede guard (invariant 1:
// a moved generation voids and refuses), self-approval (invariant 2), and
// the duplicate-principal guard — before the decision records and the
// deny/quorum resolution applies. The round is atomic: a refusal leaves
// the record untouched except for the declared expiry/supersede flips,
// which report through Flip. Identity/eligibility are NOT this round's
// business — the Service verifies them before it, so no row lock is ever
// held across the Core identity call (§4.1 binding).
func (s *Store) RecordDecision(id, guardDigest string, now time.Time, rec DecisionRecord) (Approval, Flip, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.byID[id]
	if !ok {
		return Approval{}, FlipNone, ErrNotFound
	}
	if a.Status == StatusPending && now.After(a.ExpiresAt) {
		a.Status = StatusExpired
		return *a, FlipExpired, ErrExpired
	}
	switch a.Status {
	case StatusExpired:
		return *a, FlipNone, ErrExpired
	case StatusVoid:
		return *a, FlipNone, ErrVoided
	case StatusPending:
	default:
		return *a, FlipNone, ErrNotPending
	}
	if a.ChangeDigest != guardDigest {
		a.Status = StatusVoid
		a.VoidReason = "superseded by a newer generation"
		return *a, FlipSuperseded, ErrSuperseded
	}
	if a.RequestedBy == rec.By {
		return *a, FlipNone, ErrSelfApproval
	}
	for _, d := range a.Decisions {
		if d.By == rec.By {
			return *a, FlipNone, ErrAlreadyDecided
		}
	}
	a.Decisions = append(a.Decisions, rec)
	if rec.Decision == DecisionDeny {
		a.Status = StatusDenied
		a.DecidedBy, a.DecidedAt, a.Note = rec.By, &now, rec.Note
	} else if a.ApprovalsRequired <= 1 || distinctApprovers(a.Decisions) >= a.ApprovalsRequired {
		a.Status = StatusApproved
		a.DecidedBy, a.DecidedAt = rec.By, &now
		a.Note = rec.Note
	}
	return *a, FlipNone, nil
}

// isRefusal reports whether err is one of the declared decide-round
// refusals — as opposed to a durable-backend failure, which refuses with
// ErrUnavailable (503) and never masquerades as a policy decision.
func isRefusal(err error) bool {
	for _, s := range []error{ErrNotFound, ErrNotPending, ErrExpired, ErrSuperseded,
		ErrSelfApproval, ErrAlreadyDecided, ErrVoided} {
		if errors.Is(err, s) {
			return true
		}
	}
	return false
}

// Sentinel invariant failures (§5.6 binding invariants; map to problem
// details at the wire layer).
var (
	ErrNotFound     = errors.New("approval: not found")
	ErrNotPending   = errors.New("approval: not pending")
	ErrExpired      = errors.New("approval: expired")
	ErrSuperseded   = errors.New("approval: superseded by a newer generation")
	ErrSelfApproval = errors.New("approval: the change author cannot decide their own approval")
	ErrNotHuman     = errors.New("approval: only human principals with the approver role may decide")
	ErrBadDecision  = errors.New("approval: decision must be approve or deny")
	ErrNotEligible  = errors.New("approval: principal is not among the required approvers")
	ErrVoided       = errors.New("approval: void")
	// ErrUnavailable reports a durable-store failure (D-14: absent
	// backend config still serves the memory store, so this only fires
	// when a CONFIGURED backend errors) — the wire maps it to 503, never
	// to a refusal that could mask the outage.
	ErrUnavailable = errors.New("approval: store unavailable")
	// ErrAlreadyDecided keeps the exact text the wire carried before the
	// primitive split — refusal messages are pinned by the C6 contract.
	ErrAlreadyDecided = errors.New("approval: principal already decided")
)
