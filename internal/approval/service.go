package approval

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/weftplane/weftplane-gate/internal/audit"
)

// IdentityCheck re-verifies the deciding principal at decide time
// (invariant 4): token validity, human-ness, and the approver/admin role
// are the caller's to prove — Gate never trusts the request-time check
// (service accounts can never decide).
type IdentityCheck func(principal string) (human bool, viaGroups []string, err error)

// EligibilityCheck reports whether the principal satisfies the required
// approver set (group expansion against Core IAM happens here, at decide
// time — §5.6 group semantics).
type EligibilityCheck func(principal string, required []ApproverRef) (eligible bool, viaGroups []string, err error)

// Service enforces the §5.6 binding invariants on top of the Store. Now is
// overridable for tests; Clock returns the decision time.
type Service struct {
	Store       Storer
	Now         func() time.Time
	Identity    IdentityCheck
	Eligibility EligibilityCheck
}

// DefaultExpiry is §5.6's default approval window (invariant 3); Min/Max
// bound the binding path the way the compile-time spec enforces for rules.
const (
	DefaultExpiry = 24 * time.Hour
	MinExpiry     = time.Hour
	MaxExpiry     = 7 * 24 * time.Hour
)

// ErrCannotDecide wraps a refusal with the approval id for the wire layer.
type Refusal struct {
	ID  string
	Err error
	// Flip reports whether the refusal's CAS round mutated state —
	// admission writes invariant-5 flip-rows only for real flips, so a
	// repeated decide against an already-flipped approval never
	// duplicates the row.
	Flip Flip
}

func (r *Refusal) Error() string { return fmt.Sprintf("approval %s: %v", r.ID, r.Err) }
func (r *Refusal) Unwrap() error { return r.Err }

// unavailable wraps a durable-backend failure: refuse with ErrUnavailable
// so the wire layer maps it to 503 — a store error is never a policy
// refusal, and never a silent allow.
func unavailable(err error) error {
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

// Decide records one decision on a pending approval (invariants 1-5).
// The supersede digest is derived server-side, never taken from caller
// input, in a pinned order: the RECORD's snapshotted object first — it is
// exactly the object the reviewer saw via GetApproval, and unlike the
// decide wire (where structpb flattens ints above 2^53) it round-trips
// losslessly — with wireDigest (the digest of the object as it arrived on
// the decide wire, itself derived server-side by the handler) as the
// fallback ONLY for rows stored without a snapshot. Any mismatch
// with the bound ChangeDigest voids the approval and refuses with
// ErrSuperseded. Note the division of labor on a moved CR: the record
// snapshot is authoritative at decide, and it is the WRITER's exact
// live-GET digest check that refuses to stamp a CR flipped after bind —
// the approval never lands on the flipped CR. Identity and eligibility
// verify BEFORE the state-mutating rounds — an unverified caller can
// observe refusal but never flip state — and they run OUTSIDE any store
// transaction, so no row lock is ever held across the Core identity call
// (§4.1 binding). The state mutations ride the store's declared CAS
// transitions (ExpirePending, RecordDecision); every flip reports through
// the returned Refusal so admission writes flip-rows once, never per
// attempt.
func (s *Service) Decide(id, principal, wireDigest string, decision Decision, note string) (Approval, error) {
	if decision != DecisionApprove && decision != DecisionDeny {
		return Approval{}, &Refusal{ID: id, Err: ErrBadDecision}
	}
	// Both checks are wired together at startup; a missing one refuses
	// rather than silently degrading the invariant (review F3).
	if s.Identity == nil {
		return Approval{}, &Refusal{ID: id, Err: errors.New("approval: no identity verifier configured")}
	}
	if s.Eligibility == nil {
		return Approval{}, &Refusal{ID: id, Err: errors.New("approval: no eligibility checker configured")}
	}
	now := s.now()

	pre, ok, err := s.Store.Get(id)
	if err != nil {
		return Approval{}, &Refusal{ID: id, Err: unavailable(err)}
	}
	if !ok {
		return Approval{}, &Refusal{ID: id, Err: ErrNotFound}
	}
	// Invariant 3 fires before anything else: an expired pending approval
	// is a deny, and the flip happens even for an unverified caller —
	// expiry is not an identity-gated transition. Only a flip by THIS
	// call reports FlipExpired.
	if pre.Status == StatusPending && now.After(pre.ExpiresAt) {
		out, flipped, err := s.Store.ExpirePending(id, now)
		if err != nil {
			return Approval{}, &Refusal{ID: id, Err: unavailable(err)}
		}
		if flipped {
			return out, &Refusal{ID: id, Err: ErrExpired, Flip: FlipExpired}
		}
		// Resolved in between — the authoritative round below refuses on
		// the live state.
		pre, _, err = s.Store.Get(id)
		if err != nil {
			return Approval{}, &Refusal{ID: id, Err: unavailable(err)}
		}
	}
	// Terminal states refuse without flipping: a repeated decide against
	// an already-expired/voided approval observes the refusal and writes
	// no duplicate flip-row.
	switch pre.Status {
	case StatusExpired:
		return pre, &Refusal{ID: id, Err: ErrExpired}
	case StatusVoid:
		return pre, &Refusal{ID: id, Err: ErrVoided}
	case StatusPending:
	default:
		return pre, &Refusal{ID: id, Err: ErrNotPending}
	}

	// Derive the supersede digest in the pinned order: record snapshot
	// first, wire fallback only when the row predates snapshotting. A
	// snapshot that no longer parses refuses fail-closed — it can never
	// silently match (or fail to match) the bound generation. This sits
	// before identity so the refusal is observable, matching the expiry
	// posture: no state mutation, nothing to flip.
	changeDigest := wireDigest
	if len(pre.Object) > 0 {
		d, err := audit.ObjectSpecDigest(pre.Object)
		if err != nil {
			return pre, &Refusal{ID: id, Err: fmt.Errorf("approval: snapshotted object no longer parses: %w", err)}
		}
		changeDigest = d
	}

	// Identity re-verification (invariant 4) BEFORE the supersede void:
	// refusal is observable by anyone, state mutation is not. The checks
	// are pure over the pre-read row — RequiredApprovers is immutable on
	// a pending approval, so no lock is needed across the Core call.
	human, idGroups, err := s.Identity(principal)
	if err != nil {
		return pre, &Refusal{ID: id, Err: err}
	}
	if !human {
		return pre, &Refusal{ID: id, Err: ErrNotHuman}
	}
	// Eligibility against the rule's required approvers (§5.6).
	eligible, viaGroups, err := s.Eligibility(principal, pre.RequiredApprovers)
	if err != nil {
		return pre, &Refusal{ID: id, Err: err}
	}
	if !eligible {
		return pre, &Refusal{ID: id, Err: ErrNotEligible}
	}
	idGroups = append(idGroups, viaGroups...)

	// The serialized decide round: supersede guard (invariant 1 — the
	// change digest must still match the bound generation, else void +
	// refuse), self-approval (invariant 2), duplicate guard, record, and
	// the deny/quorum resolution — atomic in both backends. The round
	// stamps a fresh clock capture: `now` predates the identity call, and
	// a capture taken there would let an approval expiring DURING
	// verification record instead of flipping.
	roundNow := s.now()
	out, flip, err := s.Store.RecordDecision(id, changeDigest, roundNow, DecisionRecord{By: principal, At: roundNow, Decision: decision, Note: note, ViaGroups: idGroups})
	if err != nil {
		// A declared refusal keeps its invariant mapping; a durable-backend
		// failure is a 503, never a policy refusal.
		if !isRefusal(err) {
			return Approval{}, &Refusal{ID: id, Err: unavailable(err)}
		}
		return out, &Refusal{ID: id, Err: err, Flip: flip}
	}
	return out, nil
}

// Expire sweeps every pending approval past its deadline to expired
// (invariant 3: timeout is a deny, never a silent pass — the admission
// re-evaluation treats expired as ApprovalExpired). Each flip is a
// compare-and-swap: a decide racing the sweep wins, and the sweep never
// overwrites a resolved state. Returns the swept ids.
func (s *Service) Expire() []string {
	now := s.now()
	var swept []string
	list, err := s.Store.List()
	if err != nil {
		// A sweep over an unavailable store sweeps nothing — the next
		// tick retries; the deadline CAS at decide time still fires.
		return nil
	}
	for _, a := range list {
		if a.Status != StatusPending || !now.After(a.ExpiresAt) {
			continue
		}
		if _, flipped, err := s.Store.ExpirePending(a.ID, now); err != nil || !flipped {
			continue
		}
		swept = append(swept, a.ID)
	}
	return swept
}

// Satisfied reports whether the approval is in a state that unblocks the
// deploy re-evaluation.
func Satisfied(a Approval) bool { return a.Status == StatusApproved }

// RequireRequest is the admission-side binding for a require-approval
// verdict (§6.4): the verdict's decision id, the canonical-JSON sha256 of
// the object as evaluated, and the deciding rule's approval window.
type RequireRequest struct {
	DecisionID   string
	ChangeDigest string
	Object       json.RawMessage
	SubjectKind  string
	SubjectNS    string
	SubjectName  string
	Workspace    string
	RequestedBy  string
	Approvers    []ApproverRef
	// RuleIDs ride the binding so the satisfied-consult can carry the
	// original rule IDs as evidence (§6.4 condition flip).
	RuleIDs           []string
	ApprovalsRequired int
	Expiry            time.Duration
}

// Observe binds a require-approval verdict to an approval (§6.4): a
// pending approval on the same subject at the same generation is reused
// (idempotent re-evaluation — retries must not stack approvals), pending
// approvals at a moved generation are voided superseded (§6.4 supersede),
// and a new pending approval is created for this generation. Returns the
// live approval plus the approvals voided by this call (for the audit
// chain).
func (s *Service) Observe(req RequireRequest) (Approval, []Approval, error) {
	if req.DecisionID == "" || req.ChangeDigest == "" {
		return Approval{}, nil, errors.New("approval: binding requires a decision id and a change digest")
	}
	if req.SubjectKind == "" || req.SubjectName == "" {
		return Approval{}, nil, errors.New("approval: binding requires a subject")
	}
	if len(req.Approvers) == 0 {
		return Approval{}, nil, errors.New("approval: binding requires at least one required approver")
	}
	if req.ApprovalsRequired < 0 {
		return Approval{}, nil, errors.New("approval: approvalsRequired must not be negative")
	}
	required := req.ApprovalsRequired
	if required == 0 {
		required = 1
	}
	// §5.6 invariant 3: the window is bounded 1h–7d, default 24h — a
	// misconfigured binding is an error, never an unbounded hold.
	expiry := req.Expiry
	if expiry == 0 {
		expiry = DefaultExpiry
	}
	if expiry < MinExpiry || expiry > MaxExpiry {
		return Approval{}, nil, errors.New("approval: expiry outside the bounded 1h-7d window (invariant 3)")
	}
	now := s.now()
	existing, err := s.Store.BySubject(req.SubjectKind, req.SubjectNS, req.SubjectName)
	if err != nil {
		return Approval{}, nil, unavailable(err)
	}
	var voided []Approval
	var resolved *Approval
	for i := range existing {
		a := existing[i]
		if a.ChangeDigest != req.ChangeDigest {
			if a.Status != StatusPending {
				continue
			}
			// The void is a compare-and-swap: a decide racing the
			// re-evaluation wins, and the stale approval stays as it resolved.
			updated, flipped, err := s.Store.VoidPending(a.ID, "superseded by a newer generation")
			if err != nil {
				return Approval{}, nil, unavailable(err)
			}
			if !flipped {
				continue
			}
			// The audited void carries the POST-void state, not the stale
			// pre-void copy the subject scan returned.
			voided = append(voided, updated)
			continue
		}
		if a.Status == StatusPending {
			if a.ApprovalsRequired == required && sameApprovers(a.RequiredApprovers, req.Approvers) {
				// Same generation: reuse, refreshing nothing — the window
				// stays the one the rule declared (a moved expiry is a
				// policy change that re-evaluates anyway). First-binder-wins
				// (contract-accepted): the reused approval keeps its original
				// DecisionID even as each admission decision mints its own id.
				return a, voided, nil
			}
			// A re-shaped window on the same bytes supersedes the stale
			// pending: the old approver set must not decide the new rule.
			updated, flipped, err := s.Store.VoidPending(a.ID, "superseded by a re-shaped approval window")
			if err != nil {
				return Approval{}, nil, unavailable(err)
			}
			if flipped {
				voided = append(voided, updated)
			}
			continue
		}
		// A void row is not a decision: it was superseded, and the current
		// rule must get a fresh window over these bytes.
		if a.Status == StatusVoid {
			continue
		}
		// Same generation, already resolved: the change was decided. Reuse
		// the resolution instead of opening a fresh window — an approved
		// change stays approved for these exact bytes (the operator's own
		// metadata writes re-enter admission at the same digest), and a
		// denied or expired one stays decided (the remedy is a new
		// generation, not approver shopping).
		if a.ApprovalsRequired == required && sameApprovers(a.RequiredApprovers, req.Approvers) {
			// Latest decision wins; a timestamp tie breaks on ID so the
			// unordered subject scan is deterministic.
			if resolved == nil {
				cp := a
				resolved = &cp
			} else if t, rt := resolvedAt(a), resolvedAt(*resolved); t.After(rt) || (t.Equal(rt) && a.ID > resolved.ID) {
				cp := a
				resolved = &cp
			}
		}
	}
	if resolved != nil {
		return *resolved, voided, nil
	}
	a, err := s.Store.Create(&Approval{
		DecisionID:        req.DecisionID,
		ChangeDigest:      req.ChangeDigest,
		Object:            req.Object,
		SubjectKind:       req.SubjectKind,
		SubjectNS:         req.SubjectNS,
		SubjectName:       req.SubjectName,
		Workspace:         req.Workspace,
		RequestedBy:       req.RequestedBy,
		RequiredApprovers: req.Approvers,
		RuleIDs:           req.RuleIDs,
		ApprovalsRequired: required,
		ExpiresAt:         now.Add(expiry),
	})
	if err != nil {
		return Approval{}, nil, unavailable(err)
	}
	return *a, voided, nil
}

// sameApprovers reports whether two approver sets are equal regardless of
// order — a re-evaluation must not treat a reordered rule as a new window.
func sameApprovers(a, b []ApproverRef) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[ApproverRef]int, len(a))
	for _, r := range a {
		seen[r]++
	}
	for _, r := range b {
		if seen[r] == 0 {
			return false
		}
		seen[r]--
	}
	return true
}

// resolvedAt orders resolved approvals for reuse: the latest decision wins.
func resolvedAt(a Approval) time.Time {
	if a.DecidedAt != nil {
		return *a.DecidedAt
	}
	return a.CreatedAt
}

func distinctApprovers(ds []DecisionRecord) int {
	seen := map[string]bool{}
	for _, d := range ds {
		if d.Decision == DecisionApprove {
			seen[d.By] = true
		}
	}
	return len(seen)
}
