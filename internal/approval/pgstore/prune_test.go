package pgstore_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/weftplane/weftplane-gate/internal/approval"
	"github.com/weftplane/weftplane-gate/internal/approval/pgstore"
)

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

func TestPruneApprovalsBeforeSkipsPendingAndRecent(t *testing.T) {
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
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { conn.Close(context.Background()) })
	if _, err := conn.Exec(ctx, `truncate gate.approvals`); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	now := time.Now().UTC()
	mk := func(n int, name string) *approval.Approval {
		digest := "sha256:" + strings.Repeat(string(rune('a'+n)), 64)
		a, err := s.Create(&approval.Approval{
			DecisionID: "0192decision-" + name, ChangeDigest: digest,
			SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: name,
			Workspace: "ws", RequestedBy: "0192author",
			RequiredApprovers: []approval.ApproverRef{{Type: "user", ID: "0192approver"}},
			RuleIDs:           []string{"r.req"}, ApprovalsRequired: 1, ExpiresAt: now.Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		return a
	}
	oldVoid := mk(0, "old-void")
	if _, ok, err := s.VoidPending(oldVoid.ID, "superseded"); err != nil || !ok {
		t.Fatalf("void old: ok=%v err=%v", ok, err)
	}
	oldExpired := mk(1, "old-expired")
	if _, ok, err := s.ExpirePending(oldExpired.ID, now.Add(2*time.Hour)); err != nil || !ok {
		t.Fatalf("expire old: ok=%v err=%v", ok, err)
	}
	oldPending := mk(2, "old-pending")
	recentVoid := mk(3, "recent-void")
	if _, ok, err := s.VoidPending(recentVoid.ID, "superseded"); err != nil || !ok {
		t.Fatalf("void recent: ok=%v err=%v", ok, err)
	}

	cutoff := now.Add(-time.Hour)
	for _, id := range []string{oldVoid.ID, oldExpired.ID, oldPending.ID} {
		if _, err := conn.Exec(ctx, `update gate.approvals set created_at = $2 where id = $1`, id, now.Add(-48*time.Hour)); err != nil {
			t.Fatalf("age row: %v", err)
		}
	}
	if _, err := conn.Exec(ctx, `update gate.approvals set created_at = $2 where id = $1`, recentVoid.ID, now.Add(-time.Minute)); err != nil {
		t.Fatalf("age recent row: %v", err)
	}

	n, err := s.CountApprovalsBefore(ctx, cutoff)
	if err != nil || n != 2 {
		t.Fatalf("count before = %d, %v, want 2 terminal old rows", n, err)
	}
	pruned, err := s.PruneApprovalsBefore(ctx, cutoff)
	if err != nil || pruned != 2 {
		t.Fatalf("pruned = %d, %v, want 2", pruned, err)
	}
	for _, gone := range []string{oldVoid.ID, oldExpired.ID} {
		if _, ok, err := s.Get(gone); err != nil || ok {
			t.Fatalf("pruned approval %s still present: ok=%v err=%v", gone, ok, err)
		}
	}
	if _, ok, err := s.Get(oldPending.ID); err != nil || !ok {
		t.Fatalf("pending approval %s must survive retention: ok=%v err=%v", oldPending.ID, ok, err)
	}
	if _, ok, err := s.Get(recentVoid.ID); err != nil || !ok {
		t.Fatalf("recent terminal approval %s must survive: ok=%v err=%v", recentVoid.ID, ok, err)
	}
	if n, err := s.CountApprovalsBefore(ctx, cutoff); err != nil || n != 0 {
		t.Fatalf("count after prune = %d, %v", n, err)
	}
}
