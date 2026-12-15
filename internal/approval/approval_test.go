package approval

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	digest  = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	author  = "0192author"
	humanOK = "0192human"
)

func testService(t *testing.T, now time.Time) (*Service, *Approval) {
	t.Helper()
	svc := &Service{
		Store: NewStore(),
		Now:   func() time.Time { return now },
		Identity: func(principal string) (bool, []string, error) {
			if principal == humanOK || principal == "0192bob" || principal == author {
				return true, []string{"team-sre"}, nil
			}
			return false, nil, nil
		},
		Eligibility: func(principal string, required []ApproverRef) (bool, []string, error) {
			for _, r := range required {
				if r.Type == "group" && r.ID == "team-sre" {
					return true, []string{"team-sre"}, nil
				}
			}
			return false, nil, nil
		},
	}
	a, _ := svc.Store.Create(&Approval{
		DecisionID:        "0192decision",
		ChangeDigest:      digest,
		SubjectKind:       "AgentRelease",
		SubjectNS:         "ai-agents",
		SubjectName:       "sre-assistant-prod",
		RequestedBy:       author,
		RequiredApprovers: []ApproverRef{{Type: "group", ID: "team-sre"}},
		ApprovalsRequired: 1,
		ExpiresAt:         now.Add(24 * time.Hour),
	})
	return svc, a
}

func refusalErr(t *testing.T, err error) error {
	t.Helper()
	var r *Refusal
	if errors.As(err, &r) {
		return r.Err
	}
	return err
}

func TestDecideApproveUnblocks(t *testing.T) {
	svc, a := testService(t, time.Now())
	got, err := svc.Decide(a.ID, humanOK, digest, DecisionApprove, "lgtm")
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if got.Status != StatusApproved {
		t.Fatalf("want approved, got %s", got.Status)
	}
	if !Satisfied(got) {
		t.Fatal("approved approval must satisfy the re-evaluation")
	}
}

func TestSelfApprovalRefused(t *testing.T) {
	svc, a := testService(t, time.Now())
	_, err := svc.Decide(a.ID, author, digest, DecisionApprove, "")
	if refusalErr(t, err) != ErrSelfApproval {
		t.Fatalf("want ErrSelfApproval, got %v", err)
	}
}

// TestCorruptedSnapshotRefusesBeforeIdentity pins the corrupted-row
// posture: a snapshot PRESENT but undigestable refuses fail-closed — the
// wire digest is never consulted for a snapshot row (a tampered-at-rest
// snapshot cannot be bypassed via the wire), identity is never verified
// (the refusal is observable, nothing flips), and the refusal is
// identical for every wire input. Two corruption classes: valid JSON the
// digest cannot bind (no spec — the class that survives jsonb, so it is
// the one the PG contract can seed) and raw truncated JSON (memory-only;
// jsonb rejects it at insert).
func TestCorruptedSnapshotRefusesBeforeIdentity(t *testing.T) {
	now := time.Now()
	identityCalled := false
	svc := &Service{
		Store: NewStore(),
		Now:   func() time.Time { return now },
		Identity: func(string) (bool, []string, error) {
			identityCalled = true
			return true, nil, nil
		},
		Eligibility: func(string, []ApproverRef) (bool, []string, error) { return true, nil, nil },
	}
	objects := map[string]json.RawMessage{
		"no-spec":   json.RawMessage(`{"apiVersion":"weftplane.io/v1","kind":"AgentRelease"}`),
		"truncated": json.RawMessage(`{"spec":`),
	}
	for name, obj := range objects {
		a, err := svc.Store.Create(&Approval{
			DecisionID: "0192corrupt-" + name, ChangeDigest: digest,
			SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "corrupt-" + name,
			RequestedBy: author, RequiredApprovers: []ApproverRef{{Type: "group", ID: "team-sre"}},
			ApprovalsRequired: 1, ExpiresAt: now.Add(time.Hour),
			Object: obj,
		})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for i, wire := range []string{digest, "sha256:" + strings.Repeat("ff", 32)} {
			_, err := svc.Decide(a.ID, humanOK, wire, DecisionApprove, "")
			var r *Refusal
			if !errors.As(err, &r) || !strings.Contains(r.Err.Error(), "no longer parses") {
				t.Fatalf("%s wire %d: want parse refusal, got %v", name, i, err)
			}
		}
		got, ok, err := svc.Store.Get(a.ID)
		if err != nil || !ok || got.Status != StatusPending {
			t.Fatalf("%s: corrupt decide must not flip: ok=%v status=%s err=%v", name, ok, got.Status, err)
		}
	}
	if identityCalled {
		t.Fatal("corrupt-snapshot refusal must fire before identity")
	}
}

func TestSupersededVoids(t *testing.T) {
	svc, a := testService(t, time.Now())
	moved := "sha256:ffffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211ff"
	_, err := svc.Decide(a.ID, humanOK, moved, DecisionApprove, "")
	if refusalErr(t, err) != ErrSuperseded {
		t.Fatalf("want ErrSuperseded, got %v", err)
	}
	got, _, _ := svc.Store.Get(a.ID)
	if got.Status != StatusVoid || got.VoidReason == "" {
		t.Fatalf("superseded approval must void with a reason, got %s/%q", got.Status, got.VoidReason)
	}
	// A superseded approval can never be decided again.
	if _, err := svc.Decide(a.ID, humanOK, digest, DecisionApprove, ""); refusalErr(t, err) != ErrVoided {
		t.Fatalf("want ErrVoided after supersede, got %v", err)
	}
}

func TestExpiryIsADeny(t *testing.T) {
	now := time.Now()
	svc, a := testService(t, now)
	// Decide after the deadline: refused, and the approval records expired.
	svc.Now = func() time.Time { return now.Add(25 * time.Hour) }
	if _, err := svc.Decide(a.ID, humanOK, digest, DecisionApprove, ""); refusalErr(t, err) != ErrExpired {
		t.Fatalf("want ErrExpired, got %v", err)
	}
	got, _, _ := svc.Store.Get(a.ID)
	if got.Status != StatusExpired {
		t.Fatalf("want expired, got %s", got.Status)
	}
}

func TestExpireSweeper(t *testing.T) {
	now := time.Now()
	svc, a := testService(t, now)
	b, _ := svc.Store.Create(&Approval{DecisionID: "d2", ChangeDigest: digest, RequestedBy: author,
		ExpiresAt: now.Add(2 * time.Hour), ApprovalsRequired: 1})
	svc.Now = func() time.Time { return now.Add(25 * time.Hour) }
	swept := svc.Expire()
	if len(swept) != 2 {
		t.Fatalf("want both swept, got %v", swept)
	}
	for _, id := range []string{a.ID, b.ID} {
		got, _, _ := svc.Store.Get(id)
		if got.Status != StatusExpired {
			t.Fatalf("%s: want expired, got %s", id, got.Status)
		}
	}
}

func TestDenyIsImmediate(t *testing.T) {
	svc, a := testService(t, time.Now())
	got, err := svc.Decide(a.ID, humanOK, digest, DecisionDeny, "not yet")
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if got.Status != StatusDenied {
		t.Fatalf("want denied, got %s", got.Status)
	}
}

func TestQuorumCountsDistinctPrincipals(t *testing.T) {
	now := time.Now()
	svc, a := testService(t, now)
	a.ApprovalsRequired = 2
	svc.Store.(*Store).Seed(*a)
	if _, err := svc.Decide(a.ID, "0192bob", digest, DecisionApprove, ""); err != nil {
		t.Fatalf("first approve: %v", err)
	}
	got, _, _ := svc.Store.Get(a.ID)
	if got.Status != StatusPending {
		t.Fatalf("quorum unmet must stay pending, got %s", got.Status)
	}
	if _, err := svc.Decide(a.ID, humanOK, digest, DecisionApprove, ""); err != nil {
		t.Fatalf("second approve: %v", err)
	}
	got, _, _ = svc.Store.Get(a.ID)
	if got.Status != StatusApproved {
		t.Fatalf("quorum met must approve, got %s", got.Status)
	}
	if got.DecidedBy != humanOK {
		t.Fatalf("decided_by must be the final approver, got %s", got.DecidedBy)
	}
}

func TestServiceAccountsCannotDecide(t *testing.T) {
	svc, a := testService(t, time.Now())
	_, err := svc.Decide(a.ID, "system:serviceaccount:weftplane:default", digest, DecisionApprove, "")
	if refusalErr(t, err) != ErrNotHuman {
		t.Fatalf("want ErrNotHuman, got %v", err)
	}
}

func TestStaleDecideRefused(t *testing.T) {
	svc, a := testService(t, time.Now())
	if _, err := svc.Decide(a.ID, humanOK, digest, DecisionApprove, ""); err != nil {
		t.Fatalf("decide: %v", err)
	}
	if _, err := svc.Decide(a.ID, "0192bob", digest, DecisionDeny, ""); refusalErr(t, err) != ErrNotPending {
		t.Fatalf("want ErrNotPending, got %v", err)
	}
}

func TestIneligibleApproverRefused(t *testing.T) {
	svc, a := testService(t, time.Now())
	svc.Eligibility = func(string, []ApproverRef) (bool, []string, error) { return false, nil, nil }
	svc.Identity = func(string) (bool, []string, error) { return true, nil, nil }
	if _, err := svc.Decide(a.ID, "0192outsider", digest, DecisionApprove, ""); refusalErr(t, err) != ErrNotEligible {
		t.Fatalf("want ErrNotEligible, got %v", err)
	}
}

func TestObserveBindsAndIsIdempotent(t *testing.T) {
	svc := &Service{Store: NewStore(), Now: func() time.Time { return time.Now() }}
	req := RequireRequest{
		DecisionID: "d1", ChangeDigest: digest, SubjectKind: "AgentRelease",
		SubjectNS: "ai-agents", SubjectName: "one", RequestedBy: "0192author",
		Approvers: []ApproverRef{{Type: "group", ID: "team-sre"}},
	}
	a1, voided, err := svc.Observe(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(voided) != 0 || a1.Status != StatusPending {
		t.Fatalf("first bind: %+v voided %v", a1, voided)
	}
	a2, voided, err := svc.Observe(req)
	if err != nil {
		t.Fatal(err)
	}
	if a2.ID != a1.ID || len(voided) != 0 {
		t.Fatalf("same generation must reuse the approval, got %s vs %s", a1.ID, a2.ID)
	}
}

func TestObserveSupersedesMovedGeneration(t *testing.T) {
	svc := &Service{Store: NewStore(), Now: func() time.Time { return time.Now() }}
	req := RequireRequest{
		DecisionID: "d1", ChangeDigest: digest, SubjectKind: "AgentRelease",
		SubjectNS: "ai-agents", SubjectName: "one", RequestedBy: "0192author",
		Approvers: []ApproverRef{{Type: "group", ID: "team-sre"}},
	}
	a1, _, err := svc.Observe(req)
	if err != nil {
		t.Fatal(err)
	}
	moved := req
	moved.ChangeDigest = "sha256:ffffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211ff"
	moved.DecisionID = "d2"
	a2, voided, err := svc.Observe(moved)
	if err != nil {
		t.Fatal(err)
	}
	if a2.ID == a1.ID {
		t.Fatal("moved generation must create a new approval")
	}
	if len(voided) != 1 || voided[0].ID != a1.ID || voided[0].Status != StatusVoid {
		t.Fatalf("old generation must void superseded, got %+v", voided)
	}
}

func TestObserveReusesApprovedSameGeneration(t *testing.T) {
	now := time.Now()
	svc, _ := testService(t, now)
	req := RequireRequest{
		DecisionID: "d1", ChangeDigest: digest, SubjectKind: "AgentRelease",
		SubjectNS: "ai-agents", SubjectName: "sre-assistant-prod", RequestedBy: author,
		Approvers: []ApproverRef{{Type: "group", ID: "team-sre"}},
	}
	a, _, err := svc.Observe(req)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := svc.Decide(a.ID, humanOK, digest, DecisionApprove, "")
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	again, voided, err := svc.Observe(req)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != approved.ID || again.Status != StatusApproved || len(voided) != 0 {
		t.Fatalf("approved generation must be reused, got %+v voided %v", again, voided)
	}
	if !Satisfied(again) {
		t.Fatal("reused approved approval must satisfy the re-evaluation")
	}
}

func TestObserveKeepsDeniedSameGeneration(t *testing.T) {
	now := time.Now()
	svc, _ := testService(t, now)
	req := RequireRequest{
		DecisionID: "d1", ChangeDigest: digest, SubjectKind: "AgentRelease",
		SubjectNS: "ai-agents", SubjectName: "sre-assistant-prod", RequestedBy: author,
		Approvers: []ApproverRef{{Type: "group", ID: "team-sre"}},
	}
	a, _, err := svc.Observe(req)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := svc.Decide(a.ID, humanOK, digest, DecisionDeny, "not this change")
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	again, voided, err := svc.Observe(req)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != denied.ID || again.Status != StatusDenied || len(voided) != 0 {
		t.Fatalf("denied generation must stay decided, got %+v voided %v", again, voided)
	}
}

func TestObserveKeepsExpiredSameGeneration(t *testing.T) {
	now := time.Now()
	svc, _ := testService(t, now)
	req := RequireRequest{
		DecisionID: "d1", ChangeDigest: digest, SubjectKind: "AgentRelease",
		SubjectNS: "ai-agents", SubjectName: "sre-assistant-prod", RequestedBy: author,
		Approvers: []ApproverRef{{Type: "group", ID: "team-sre"}},
	}
	a, _, err := svc.Observe(req)
	if err != nil {
		t.Fatal(err)
	}
	expired, flipped, err := svc.Store.ExpirePending(a.ID, now.Add(25*time.Hour))
	if err != nil || !flipped {
		t.Fatalf("expire: flipped=%v err=%v", flipped, err)
	}
	again, voided, err := svc.Observe(req)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != expired.ID || again.Status != StatusExpired || len(voided) != 0 {
		t.Fatalf("expired generation must not reopen a window, got %+v voided %v", again, voided)
	}
}

func TestObserveReshapedWindowSupersedesPending(t *testing.T) {
	svc := &Service{Store: NewStore(), Now: func() time.Time { return time.Now() }}
	req := RequireRequest{
		DecisionID: "d1", ChangeDigest: digest, SubjectKind: "AgentRelease",
		SubjectNS: "ai-agents", SubjectName: "one", RequestedBy: author,
		Approvers: []ApproverRef{{Type: "group", ID: "team-sre"}},
	}
	a1, _, err := svc.Observe(req)
	if err != nil {
		t.Fatal(err)
	}
	reshaped := req
	reshaped.DecisionID = "d2"
	reshaped.Approvers = []ApproverRef{{Type: "group", ID: "team-security"}}
	a2, voided, err := svc.Observe(reshaped)
	if err != nil {
		t.Fatal(err)
	}
	if a2.ID == a1.ID || len(voided) != 1 || voided[0].ID != a1.ID {
		t.Fatalf("re-shaped window must supersede the stale pending, got %+v voided %v", a2, voided)
	}
}

func TestObserveVoidSameDigestOpensNewWindow(t *testing.T) {
	now := time.Now()
	svc, _ := testService(t, now)
	req := RequireRequest{
		DecisionID: "d1", ChangeDigest: digest, SubjectKind: "AgentRelease",
		SubjectNS: "ai-agents", SubjectName: "sre-assistant-prod", RequestedBy: author,
		Approvers: []ApproverRef{{Type: "group", ID: "team-sre"}},
	}
	a1, _, err := svc.Observe(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Store.VoidPending(a1.ID, "superseded"); err != nil {
		t.Fatal(err)
	}
	a2, voided, err := svc.Observe(req)
	if err != nil {
		t.Fatal(err)
	}
	if a2.ID == a1.ID || a2.Status != StatusPending || len(voided) != 0 {
		t.Fatalf("a void row is not a decision; the current rule needs a fresh window, got %+v voided %v", a2, voided)
	}
}

func TestCreateDedupeRespectsApproverShape(t *testing.T) {
	st := NewStore()
	a1, err := st.Create(&Approval{
		SubjectKind: "AgentRelease", SubjectNS: "ns", SubjectName: "n",
		ChangeDigest: digest, ApprovalsRequired: 1,
		RequiredApprovers: []ApproverRef{{Type: "group", ID: "g1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	a2, err := st.Create(&Approval{
		SubjectKind: "AgentRelease", SubjectNS: "ns", SubjectName: "n",
		ChangeDigest: digest, ApprovalsRequired: 1,
		RequiredApprovers: []ApproverRef{{Type: "group", ID: "g2"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if a2.ID == a1.ID {
		t.Fatal("create dedupe bound a row under a different approver set")
	}
}

func TestObserveRefusesUnbindable(t *testing.T) {
	svc := &Service{Store: NewStore()}
	if _, _, err := svc.Observe(RequireRequest{SubjectKind: "AgentRelease", SubjectName: "x", Approvers: []ApproverRef{{Type: "user", ID: "u"}}}); err == nil {
		t.Fatal("missing decision id must refuse")
	}
	if _, _, err := svc.Observe(RequireRequest{DecisionID: "d", ChangeDigest: "sha256:x", SubjectKind: "AgentRelease", SubjectName: "x"}); err == nil {
		t.Fatal("missing approvers must refuse")
	}
	if _, _, err := svc.Observe(RequireRequest{DecisionID: "d", ChangeDigest: "sha256:x", SubjectKind: "AgentRelease",
		SubjectName: "x", Approvers: []ApproverRef{{Type: "user", ID: "u"}}, ApprovalsRequired: -1}); err == nil {
		t.Fatal("negative quorum must refuse")
	}
	if _, _, err := svc.Observe(RequireRequest{DecisionID: "d", ChangeDigest: "sha256:x", SubjectKind: "AgentRelease",
		SubjectName: "x", Approvers: []ApproverRef{{Type: "user", ID: "u"}}, Expiry: 30 * time.Minute}); err == nil {
		t.Fatal("sub-1h expiry must refuse (invariant 3 bound)")
	}
}

// TestUnconfiguredChecksRefuse pins F3's symmetry: a missing identity OR
// eligibility check refuses — neither invariant silently degrades.
func TestUnconfiguredChecksRefuse(t *testing.T) {
	svc, a := testService(t, time.Now())
	svc.Eligibility = nil
	if _, err := svc.Decide(a.ID, humanOK, digest, DecisionApprove, ""); refusalErr(t, err) == nil ||
		refusalErr(t, err).Error() != "approval: no eligibility checker configured" {
		t.Fatalf("nil eligibility must refuse, got %v", err)
	}
	svc, a = testService(t, time.Now())
	svc.Identity = nil
	if _, err := svc.Decide(a.ID, humanOK, digest, DecisionApprove, ""); refusalErr(t, err) == nil ||
		refusalErr(t, err).Error() != "approval: no identity verifier configured" {
		t.Fatalf("nil identity must refuse, got %v", err)
	}
}

func TestBadVerbRefused(t *testing.T) {
	svc, a := testService(t, time.Now())
	if _, err := svc.Decide(a.ID, humanOK, digest, "abstain", ""); refusalErr(t, err) != ErrBadDecision {
		t.Fatalf("want ErrBadDecision, got %v", err)
	}
}

func TestDuplicatePrincipalRefused(t *testing.T) {
	now := time.Now()
	svc, a := testService(t, now)
	a.ApprovalsRequired = 2
	svc.Store.(*Store).Seed(*a)
	if _, err := svc.Decide(a.ID, humanOK, digest, DecisionApprove, ""); err != nil {
		t.Fatal(err)
	}
	// The same principal decides again while the quorum is still unmet:
	// refused, and the refusal must not have appended a second record.
	if _, err := svc.Decide(a.ID, humanOK, digest, DecisionApprove, ""); err == nil ||
		!strings.Contains(err.Error(), "already decided") {
		t.Fatalf("duplicate principal must refuse, got %v", err)
	}
	got, _, _ := svc.Store.Get(a.ID)
	if len(got.Decisions) != 1 {
		t.Fatalf("duplicate must not append a record, got %d", len(got.Decisions))
	}
}

// Contract tests for the declared CAS transitions the §4.1 Postgres
// backend must reproduce — the memory store here is the reference
// semantics (SHA-A).

func seedPrimitive(t *testing.T, now time.Time, mutate func(*Approval)) (*Service, *Approval) {
	t.Helper()
	svc, a := testService(t, now)
	if mutate != nil {
		mutate(a)
	}
	svc.Store.(*Store).Seed(*a)
	return svc, a
}

func TestExpirePendingCAS(t *testing.T) {
	now := time.Now()
	// Not yet past expiry: no flip.
	svc, a := seedPrimitive(t, now, nil)
	if _, flipped, _ := svc.Store.ExpirePending(a.ID, now.Add(time.Minute)); flipped {
		t.Fatal("unexpired approval must not flip")
	}
	// Past expiry: flip.
	svc, a = seedPrimitive(t, now, func(a *Approval) { a.ExpiresAt = now.Add(-time.Minute) })
	if _, flipped, _ := svc.Store.ExpirePending(a.ID, now.Add(time.Hour)); !flipped {
		t.Fatal("expired approval must flip")
	}
	got, _, _ := svc.Store.Get(a.ID)
	if got.Status != StatusExpired {
		t.Fatalf("want expired, got %s", got.Status)
	}
	// Already resolved: the CAS never overwrites a resolved state.
	if _, flipped, _ := svc.Store.ExpirePending(a.ID, now.Add(2*time.Hour)); flipped {
		t.Fatal("resolved approval must not flip again")
	}
	if _, ok, _ := svc.Store.Get("missing"); ok {
		t.Fatal("missing approval cannot flip")
	}
}

func TestVoidPendingCAS(t *testing.T) {
	now := time.Now()
	svc, a := seedPrimitive(t, now, nil)
	if _, ok, _ := svc.Store.VoidPending("missing", "x"); ok {
		t.Fatal("missing approval cannot void")
	}
	if _, flipped, _ := svc.Store.VoidPending(a.ID, "superseded"); !flipped {
		t.Fatal("pending approval must void")
	}
	got, _, _ := svc.Store.Get(a.ID)
	if got.Status != StatusVoid || got.VoidReason != "superseded" {
		t.Fatalf("want void/superseded, got %s/%s", got.Status, got.VoidReason)
	}
	// A resolved approval stays resolved — the decide that raced wins.
	if _, flipped, _ := svc.Store.VoidPending(a.ID, "again"); flipped {
		t.Fatal("resolved approval must not void")
	}
}

func TestRecordDecisionFlipContract(t *testing.T) {
	now := time.Now()
	// Expiry flip: the round refuses AND flips in one atomic step.
	svc, a := seedPrimitive(t, now, func(a *Approval) { a.ExpiresAt = now.Add(-time.Hour) })
	_, flip, err := svc.Store.RecordDecision(a.ID, digest, now, DecisionRecord{By: humanOK, Decision: DecisionApprove})
	if !errors.Is(err, ErrExpired) || flip != FlipExpired {
		t.Fatalf("want FlipExpired/ErrExpired, got flip=%d err=%v", flip, err)
	}
	got, _, _ := svc.Store.Get(a.ID)
	if got.Status != StatusExpired || len(got.Decisions) != 0 {
		t.Fatalf("expired flip must leave decisions untouched, got %s/%d", got.Status, len(got.Decisions))
	}

	// Supersede flip: a moved generation voids and refuses.
	svc, a = seedPrimitive(t, now, nil)
	_, flip, err = svc.Store.RecordDecision(a.ID, "sha256:deadbeef", now, DecisionRecord{By: humanOK, Decision: DecisionApprove})
	if !errors.Is(err, ErrSuperseded) || flip != FlipSuperseded {
		t.Fatalf("want FlipSuperseded/ErrSuperseded, got flip=%d err=%v", flip, err)
	}
	got, _, _ = svc.Store.Get(a.ID)
	if got.Status != StatusVoid || got.VoidReason != "superseded by a newer generation" {
		t.Fatalf("want void supersede, got %s/%s", got.Status, got.VoidReason)
	}

	// Terminal states refuse with FlipNone — no second flip.
	svc, a = seedPrimitive(t, now, func(a *Approval) { a.Status = StatusExpired })
	_, flip, err = svc.Store.RecordDecision(a.ID, digest, now, DecisionRecord{By: humanOK, Decision: DecisionApprove})
	if !errors.Is(err, ErrExpired) || flip != FlipNone {
		t.Fatalf("terminal expired: want FlipNone/ErrExpired, got flip=%d err=%v", flip, err)
	}
	svc, a = seedPrimitive(t, now, nil)
	if _, flipped, _ := svc.Store.VoidPending(a.ID, "x"); !flipped {
		t.Fatal("seed void failed")
	}
	_, flip, err = svc.Store.RecordDecision(a.ID, digest, now, DecisionRecord{By: humanOK, Decision: DecisionApprove})
	if !errors.Is(err, ErrVoided) || flip != FlipNone {
		t.Fatalf("terminal void: want FlipNone/ErrVoided, got flip=%d err=%v", flip, err)
	}

	// Self-approval and duplicate refusals flip nothing.
	svc, a = seedPrimitive(t, now, func(a *Approval) { a.RequestedBy = humanOK })
	_, flip, err = svc.Store.RecordDecision(a.ID, digest, now, DecisionRecord{By: humanOK, Decision: DecisionApprove})
	if !errors.Is(err, ErrSelfApproval) || flip != FlipNone {
		t.Fatalf("self-approval: want FlipNone/ErrSelfApproval, got flip=%d err=%v", flip, err)
	}
	got, _, _ = svc.Store.Get(a.ID)
	if got.Status != StatusPending {
		t.Fatalf("refused self-approval must stay pending, got %s", got.Status)
	}
}
