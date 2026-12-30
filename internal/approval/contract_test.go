// The Storer contract runs against BOTH backends: the memory store is the
// reference semantics, and the pgstore backend must reproduce it exactly
// (SHA-B). The Postgres leg skips without GATE_TEST_PG_DSN — CI provides
// the service container; locally, any Postgres works (see decision-log).
package approval_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/weftplane/weftplane-gate/internal/approval"
	"github.com/weftplane/weftplane-gate/internal/approval/pgstore"
	"github.com/weftplane/weftplane-gate/internal/audit"
)

const contractDigest = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

// dg builds a distinct well-formed digest per test row — the pgstore
// validates 32 bytes of hex strictly.
func dg(n int) string {
	return "sha256:" + strings.Repeat(fmt.Sprintf("%02x", n%256), 32)
}

func newMemoryBackend(t *testing.T) approval.Storer {
	t.Helper()
	return approval.NewStore()
}

// acquirePGTestLock serializes every Postgres-backed test binary in the
// module (approval, pgstore, audit) on one session advisory lock held on a
// dedicated connection for the duration of the test, so concurrent DDL and
// truncates cannot race across packages.
func acquirePGTestLock(t *testing.T, dsn string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("advisory lock connect: %v", err)
	}
	if _, err := conn.Exec(ctx, `select pg_advisory_lock(hashtext('weftplane_gate_pg_tests'))`); err != nil {
		_ = conn.Close(context.Background())
		t.Fatalf("advisory lock: %v", err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(context.Background(), `select pg_advisory_unlock(hashtext('weftplane_gate_pg_tests'))`)
		_ = conn.Close(context.Background())
	})
}

func newPostgresBackend(t *testing.T) approval.Storer {
	t.Helper()
	dsn := os.Getenv("GATE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("GATE_TEST_PG_DSN unset")
	}
	acquirePGTestLock(t, dsn)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s, err := pgstore.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgstore.New: %v", err)
	}
	t.Cleanup(s.Close)
	// Clean slate per test: the DDL is idempotent, the rows are not.
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("truncate connect: %v", err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `truncate gate.approvals`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	return s
}

func TestStorerContract(t *testing.T) {
	backends := map[string]func(*testing.T) approval.Storer{
		"memory":   newMemoryBackend,
		"postgres": newPostgresBackend,
	}
	for name, open := range backends {
		t.Run(name, func(t *testing.T) {
			runContract(t, open(t))
		})
	}
}

func runContract(t *testing.T, st approval.Storer) {
	t.Helper()
	now := time.Now().UTC()

	// Create assigns id/pending/created-at and the record is copied —
	// later caller mutations never alias live state.
	in := &approval.Approval{
		DecisionID: "0192decision", ChangeDigest: contractDigest,
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "sre-prod",
		Workspace: "ws", RequestedBy: "0192author",
		RequiredApprovers: []approval.ApproverRef{{Type: "group", ID: "team-sre"}},
		RuleIDs:           []string{"r.req", "gate.baseline.x"},
		ApprovalsRequired: 1, ExpiresAt: now.Add(time.Hour),
	}
	a, err := st.Create(in)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == "" || a.Status != approval.StatusPending || a.CreatedAt.IsZero() {
		t.Fatalf("create must assign id/pending/created-at, got %+v", a)
	}
	in.SubjectName = "mutated-caller"
	got, ok, err := st.Get(a.ID)
	if err != nil || !ok {
		t.Fatalf("get after create: ok=%v err=%v", ok, err)
	}
	if got.SubjectName != "sre-prod" {
		t.Fatalf("caller mutation aliased live state: %s", got.SubjectName)
	}
	// The binding's rule ids round-trip — the §6.4 condition evidence
	// derives from them.
	if len(got.RuleIDs) != 2 || got.RuleIDs[0] != "r.req" || got.RuleIDs[1] != "gate.baseline.x" {
		t.Fatalf("rule ids must round-trip: %v", got.RuleIDs)
	}

	// Get of an unknown/malformed id is not-found, never an error.
	if _, ok, err := st.Get("not-a-uuid"); err != nil || ok {
		t.Fatalf("malformed id must be not-found: ok=%v err=%v", ok, err)
	}

	// BySubject filters to the exact subject.
	if _, err := st.Create(&approval.Approval{DecisionID: "d2", ChangeDigest: dg(1),
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "other",
		RequestedBy: "0192author", RequiredApprovers: []approval.ApproverRef{{Type: "user", ID: "u"}},
		ApprovalsRequired: 1, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	subject, err := st.BySubject("AgentRelease", "ai-agents", "sre-prod")
	if err != nil || len(subject) != 1 || subject[0].ID != a.ID {
		t.Fatalf("by-subject filter: n=%d err=%v", len(subject), err)
	}

	// ExpirePending: no flip before the deadline, flip after, never a
	// resolved overwrite.
	if _, flipped, err := st.ExpirePending(a.ID, now.Add(time.Minute)); err != nil || flipped {
		t.Fatalf("unexpired must not flip: flipped=%v err=%v", flipped, err)
	}
	if _, flipped, err := st.ExpirePending(a.ID, now.Add(2*time.Hour)); err != nil || !flipped {
		t.Fatalf("expired must flip: flipped=%v err=%v", flipped, err)
	}
	if _, flipped, err := st.ExpirePending(a.ID, now.Add(3*time.Hour)); err != nil || flipped {
		t.Fatalf("resolved must not flip twice: flipped=%v err=%v", flipped, err)
	}

	// VoidPending: pending flips; a resolved approval stays resolved.
	b, err := st.Create(&approval.Approval{DecisionID: "d3", ChangeDigest: dg(2),
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "voidme",
		RequestedBy: "0192author", RequiredApprovers: []approval.ApproverRef{{Type: "user", ID: "u"}},
		ApprovalsRequired: 1, ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	v, flipped, err := st.VoidPending(b.ID, "superseded by a newer generation")
	if err != nil || !flipped || v.Status != approval.StatusVoid ||
		v.VoidReason != "superseded by a newer generation" {
		t.Fatalf("void flip: flipped=%v v=%+v err=%v", flipped, v, err)
	}
	if _, flipped, err := st.VoidPending(b.ID, "again"); err != nil || flipped {
		t.Fatalf("resolved must not void: flipped=%v err=%v", flipped, err)
	}

	// RecordDecision: expiry flip, supersede flip, self-approval,
	// duplicate, quorum — the full guard ladder.
	c, err := st.Create(&approval.Approval{DecisionID: "d4", ChangeDigest: dg(3),
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "decide-me",
		RequestedBy: "0192author", RequiredApprovers: []approval.ApproverRef{{Type: "user", ID: "u"}},
		ApprovalsRequired: 1, ExpiresAt: now.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	_, flip, err := st.RecordDecision(c.ID, dg(3), now,
		approval.DecisionRecord{By: "0192human", Decision: approval.DecisionApprove})
	if !errors.Is(err, approval.ErrExpired) || flip != approval.FlipExpired {
		t.Fatalf("expired decide: flip=%d err=%v", flip, err)
	}

	d, err := st.Create(&approval.Approval{DecisionID: "d5", ChangeDigest: dg(4),
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "moved",
		RequestedBy: "0192author", RequiredApprovers: []approval.ApproverRef{{Type: "user", ID: "u"}},
		ApprovalsRequired: 1, ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	_, flip, err = st.RecordDecision(d.ID, dg(9), now,
		approval.DecisionRecord{By: "0192human", Decision: approval.DecisionApprove})
	if !errors.Is(err, approval.ErrSuperseded) || flip != approval.FlipSuperseded {
		t.Fatalf("superseded decide: flip=%d err=%v", flip, err)
	}

	// The flips must PERSIST: re-read what the store actually holds. The
	// durable backend commits each flip before refusing — a rolled-back
	// update would leave the row pending and re-flip on the next round.
	got, ok, err = st.Get(c.ID)
	if err != nil || !ok || got.Status != approval.StatusExpired {
		t.Fatalf("expiry flip must persist: ok=%v status=%s err=%v", ok, got.Status, err)
	}
	got, ok, err = st.Get(d.ID)
	if err != nil || !ok || got.Status != approval.StatusVoid ||
		got.VoidReason != "superseded by a newer generation" {
		t.Fatalf("supersede flip must persist: ok=%v status=%s reason=%q err=%v",
			ok, got.Status, got.VoidReason, err)
	}

	// Snapshot round-trip: a row stored WITH an object decides
	// from the snapshot — the backend's object round-trip must stay
	// digest-stable through ObjectSpecDigest, including a >2^53 spec int
	// that any float64 hop would flatten.
	snap := json.RawMessage(`{"apiVersion":"weftplane.io/v1","kind":"AgentRelease","metadata":{"name":"big"},` +
		`"spec":{"artifact":{"digest":"` + dg(7) + `","repository":"r"},"threshold":9007199254740993}}`)
	snapDigest, err := audit.ObjectSpecDigest(snap)
	if err != nil {
		t.Fatal(err)
	}
	s, err := st.Create(&approval.Approval{DecisionID: "d-snap", ChangeDigest: snapDigest,
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "big",
		RequestedBy: "0192author", RequiredApprovers: []approval.ApproverRef{{Type: "user", ID: "u"}},
		ApprovalsRequired: 1, ExpiresAt: now.Add(time.Hour), Object: snap})
	if err != nil {
		t.Fatal(err)
	}
	gotSnap, ok, err := st.Get(s.ID)
	if !ok || err != nil {
		t.Fatalf("snapshot row missing: ok=%v err=%v", ok, err)
	}
	reDerived, err := audit.ObjectSpecDigest(gotSnap.Object)
	if err != nil || reDerived != snapDigest {
		t.Fatalf("snapshot round-trip not digest-stable: rederived=%s bound=%s err=%v", reDerived, snapDigest, err)
	}
	if _, flip, err := st.RecordDecision(s.ID, reDerived, now,
		approval.DecisionRecord{By: "0192human", Decision: approval.DecisionApprove}); err != nil || flip != approval.FlipNone {
		t.Fatalf("snapshot decide must resolve: flip=%d err=%v", flip, err)
	}

	// Corrupted-snapshot row: snapshot present but undigestable
	// (no spec — the corruption class jsonb can hold; raw-truncated JSON
	// cannot survive a jsonb insert and is pinned memory-side). The decide
	// refuses fail-closed BEFORE identity, for every wire digest, and
	// nothing flips — a tampered-at-rest snapshot cannot be bypassed via
	// the wire.
	bad, err := st.Create(&approval.Approval{DecisionID: "d-bad", ChangeDigest: dg(9),
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "corrupt",
		RequestedBy: "0192author", RequiredApprovers: []approval.ApproverRef{{Type: "user", ID: "u"}},
		ApprovalsRequired: 1, ExpiresAt: now.Add(time.Hour),
		Object: json.RawMessage(`{"apiVersion":"weftplane.io/v1","kind":"AgentRelease"}`)})
	if err != nil {
		t.Fatal(err)
	}
	identityCalled := false
	decideSvc := &approval.Service{Store: st, Now: func() time.Time { return now },
		Identity:    func(string) (bool, []string, error) { identityCalled = true; return true, nil, nil },
		Eligibility: func(string, []approval.ApproverRef) (bool, []string, error) { return true, nil, nil }}
	for i, wire := range []string{dg(9), dg(10)} {
		_, err := decideSvc.Decide(bad.ID, "0192human", wire, approval.DecisionApprove, "")
		var r *approval.Refusal
		if !errors.As(err, &r) || !strings.Contains(r.Err.Error(), "no longer parses") {
			t.Fatalf("corrupt decide %d: want parse refusal, got %v", i, err)
		}
	}
	if identityCalled {
		t.Fatal("corrupt-snapshot refusal must fire before identity")
	}
	if gotBad, ok, err := st.Get(bad.ID); err != nil || !ok || gotBad.Status != approval.StatusPending {
		t.Fatalf("corrupt decide must not flip: ok=%v status=%s err=%v", ok, gotBad.Status, err)
	}

	e, err := st.Create(&approval.Approval{DecisionID: "d6", ChangeDigest: dg(5),
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "quorum",
		RequestedBy: "0192author", RequiredApprovers: []approval.ApproverRef{{Type: "group", ID: "team-sre"}},
		ApprovalsRequired: 3, ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.RecordDecision(e.ID, dg(5), now,
		approval.DecisionRecord{By: "0192author", Decision: approval.DecisionApprove}); !errors.Is(err, approval.ErrSelfApproval) {
		t.Fatalf("self-approval must refuse: %v", err)
	}
	if _, _, err := st.RecordDecision(e.ID, dg(5), now,
		approval.DecisionRecord{By: "0192human", Decision: approval.DecisionApprove}); err != nil {
		t.Fatal(err)
	}
	got, _, err = st.Get(e.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != approval.StatusPending || len(got.Decisions) != 1 ||
		got.DecidedBy != "" || got.DecidedAt != nil {
		t.Fatalf("quorum unmet must stay pending, one record, no resolution: %s/%d/%s",
			got.Status, len(got.Decisions), got.DecidedBy)
	}
	// Duplicate principal while still pending: refused, no second record.
	if _, _, err := st.RecordDecision(e.ID, dg(5), now,
		approval.DecisionRecord{By: "0192human", Decision: approval.DecisionApprove}); !errors.Is(err, approval.ErrAlreadyDecided) {
		t.Fatalf("duplicate principal must refuse: %v", err)
	}
	if _, _, err := st.RecordDecision(e.ID, dg(5), now,
		approval.DecisionRecord{By: "0192human2", Decision: approval.DecisionApprove}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.RecordDecision(e.ID, dg(5), now,
		approval.DecisionRecord{By: "0192human3", Decision: approval.DecisionApprove}); err != nil {
		t.Fatal(err)
	}
	got, _, err = st.Get(e.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != approval.StatusApproved || got.DecidedBy != "0192human3" || got.DecidedAt == nil {
		t.Fatalf("quorum met must resolve approved: %s/%s/%v", got.Status, got.DecidedBy, got.DecidedAt)
	}

	// Deny resolution: persisted immediately with the resolver and note;
	// any later decide on the resolved row refuses not-pending.
	f, err := st.Create(&approval.Approval{DecisionID: "d7", ChangeDigest: dg(6),
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "deny-me",
		RequestedBy: "0192author", RequiredApprovers: []approval.ApproverRef{{Type: "user", ID: "u"}},
		ApprovalsRequired: 1, ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.RecordDecision(f.ID, dg(6), now,
		approval.DecisionRecord{By: "0192human", Decision: approval.DecisionDeny, Note: "nope"}); err != nil {
		t.Fatal(err)
	}
	got, _, err = st.Get(f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != approval.StatusDenied || got.DecidedBy != "0192human" ||
		got.DecidedAt == nil || got.Note != "nope" {
		t.Fatalf("deny resolution must persist: %s/%s/%v", got.Status, got.DecidedBy, got.DecidedAt)
	}
	if _, _, err := st.RecordDecision(f.ID, dg(6), now,
		approval.DecisionRecord{By: "0192human2", Decision: approval.DecisionApprove}); !errors.Is(err, approval.ErrNotPending) {
		t.Fatalf("decide on resolved must refuse not-pending: %v", err)
	}

	// Same-generation dedupe: a second Create on a live pending generation
	// reuses the first binder's row in BOTH backends (pg partial unique
	// index, memory scan) — first-binder-wins, never a twin.
	r1, err := st.Create(&approval.Approval{DecisionID: "d8", ChangeDigest: dg(7),
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "reuser",
		RequestedBy: "0192author", RequiredApprovers: []approval.ApproverRef{{Type: "user", ID: "u"}},
		ApprovalsRequired: 1, ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := st.Create(&approval.Approval{DecisionID: "d9", ChangeDigest: dg(7),
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "reuser",
		RequestedBy: "0192other", RequiredApprovers: []approval.ApproverRef{{Type: "user", ID: "u"}},
		ApprovalsRequired: 1, ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if r1.ID != r2.ID {
		t.Fatalf("same generation must reuse the first binder: %s != %s", r1.ID, r2.ID)
	}

	// Concurrent CAS (the §4.1 point): racing decides on one pending
	// approval resolve exactly once — one winner records, the rest refuse
	// not-pending, no double record in either backend.
	g, err := st.Create(&approval.Approval{DecisionID: "d10", ChangeDigest: dg(8),
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "racer",
		RequestedBy: "0192author", RequiredApprovers: []approval.ApproverRef{{Type: "user", ID: "u"}},
		ApprovalsRequired: 1, ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	const racers = 8
	var won atomic.Int32
	errs := make([]error, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, errs[i] = st.RecordDecision(g.ID, dg(8), now,
				approval.DecisionRecord{By: fmt.Sprintf("0192racer%d", i), Decision: approval.DecisionApprove})
		}(i)
	}
	wg.Wait()
	for _, rerr := range errs {
		if rerr == nil {
			won.Add(1)
		} else if !errors.Is(rerr, approval.ErrNotPending) {
			t.Fatalf("racer must win or refuse not-pending: %v", rerr)
		}
	}
	if won.Load() != 1 {
		t.Fatalf("exactly one racer must record, got %d", won.Load())
	}
	got, _, err = st.Get(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != approval.StatusApproved || len(got.Decisions) != 1 {
		t.Fatalf("racer resolution: %s/%d", got.Status, len(got.Decisions))
	}

	// List returns every record.
	all, err := st.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 11 {
		t.Fatalf("list must see all rows, got %d", len(all))
	}
}
