// The audit chain contract runs against BOTH backends: the memory store
// is the reference semantics and pgaudit must reproduce it — including
// byte-identical entry hashes for identical payloads. The Postgres leg
// skips without GATE_TEST_PG_DSN (CI's service container provides it).
package audit_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/audit/pgaudit"
	"github.com/weftplane/weftplane-gate/internal/runtimepolicy"
)

const contractSetHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func contractDecision(id string) *audit.Decision {
	t := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	return &audit.Decision{
		ID: id, Time: t, EvalPoint: audit.EvalDeployAdmission,
		Decision: audit.DecisionAllow, RuleIDs: []string{"r.req"}, PolicyIDs: []string{"gate.baseline.x"},
		PolicySetHash: mustHex(contractSetHash), Severity: "high", RequestID: "req-1",
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "sre-prod",
		ArtifactDigest: "sha256:" + contractSetHash, WorkspaceID: "ws", PrincipalID: "0192author",
		Evidence: []byte(`{"cosign":"verified"}`), Reason: audit.ReasonBaseline,
	}
}

func mustHex(s string) []byte {
	b := make([]byte, len(s)/2)
	for i := 0; i < len(b); i++ {
		hi := hexVal(s[2*i])
		lo := hexVal(s[2*i+1])
		b[i] = hi<<4 | lo
	}
	return b
}

func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	panic("bad hex")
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

func newPGAudit(t *testing.T) *pgaudit.Store {
	t.Helper()
	dsn := os.Getenv("GATE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("GATE_TEST_PG_DSN unset")
	}
	acquirePGTestLock(t, dsn)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s, err := pgaudit.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgaudit.New: %v", err)
	}
	t.Cleanup(s.Close)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("truncate connect: %v", err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `truncate gate.decisions, gate.audit_anchors restart identity`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if _, err := conn.Exec(ctx, `update gate.chain_state set pruned_length = 0, pruned_hash = null, pruned_at = null`); err != nil {
		t.Fatalf("reset chain state: %v", err)
	}
	return s
}

// jsonb renormalizes a negative zero to 0 on storage (PG 16 probe): a
// "-0" bound at admit would re-derive a DIFFERENT digest after the first
// round-trip and supersede the row on its first decide. The bind refuses
// the -0 form outright (isInteger), so the divergence is unreachable —
// this pin documents both halves: jsonb renormalizes, and the
// renormalized form digests exactly as the bind-time "0" form would.
func TestJSONBRoundTripNegativeZero(t *testing.T) {
	dsn := os.Getenv("GATE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("GATE_TEST_PG_DSN unset")
	}
	acquirePGTestLock(t, dsn)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close(ctx)
	var out string
	if err := conn.QueryRow(ctx, `select ($1::jsonb)::text`, `{"spec":{"x":-0}}`).Scan(&out); err != nil {
		t.Fatalf("jsonb round-trip: %v", err)
	}
	if strings.Contains(out, "-0") {
		t.Fatalf("jsonb must renormalize -0, got %s", out)
	}
	if _, err := audit.ObjectSpecDigest([]byte(`{"spec":{"x":-0}}`)); err == nil {
		t.Fatal("the bind must refuse a negative-zero spec integer")
	}
	var back []byte
	if err := conn.QueryRow(ctx, `select ($1::jsonb)::text`, `{"spec":{"x":0}}`).Scan(&back); err != nil {
		t.Fatalf("zero round-trip: %v", err)
	}
	d0, err := audit.ObjectSpecDigest([]byte(`{"spec":{"x":0}}`))
	if err != nil {
		t.Fatalf("digest 0: %v", err)
	}
	d1, err := audit.ObjectSpecDigest(back)
	if err != nil || d1 != d0 {
		t.Fatalf("renormalized form must digest as the 0 form: %s vs %s err=%v", d0, d1, err)
	}
}

func TestAuditChainContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) { runAuditContract(t, audit.NewStore()) })
	t.Run("postgres", func(t *testing.T) { runAuditContractPG(t) })
}

// A nanosecond-carrying timestamp must hash and verify identically on both
// backends: Postgres timestamptz holds only µs, so the entry hash derives
// from the µs-truncated time (payload truncates, Append normalizes the
// stored value). A full-precision hash would mismatch every real row —
// time.Now() carries nonzero nanoseconds.
func TestAuditHashNanosecondTime(t *testing.T) {
	t.Run("memory", func(t *testing.T) { runNSHash(t, audit.NewStore()) })
	t.Run("postgres", func(t *testing.T) { runNSHash(t, newPGAudit(t)) })
}

func runNSHash(t *testing.T, s interface {
	Append(*audit.Decision) error
	Verify() error
}) {
	t.Helper()
	d := contractDecision("01920000-0000-0000-0000-000000000003")
	d.Time = time.Date(2026, 11, 22, 8, 15, 42, 123456789, time.UTC)
	if err := s.Append(d); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify with nanosecond time: %v", err)
	}
	mem := audit.NewStore()
	ref := contractDecision(d.ID)
	ref.Time = d.Time
	if err := mem.Append(ref); err != nil {
		t.Fatal(err)
	}
	if string(ref.EntryHash) != string(d.EntryHash) {
		t.Fatal("entry hash diverged for a nanosecond-carrying payload")
	}
}

func runAuditContractPG(t *testing.T) {
	t.Helper()
	s := newPGAudit(t)
	runAuditContract(t, s)
	// The durable outbox: Next yields unforwarded rows in ordinal order;
	// Done marks them; a marked row never comes back.
	rows, err := s.Next()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("outbox must start with both rows, got %d", len(rows))
	}
	if err := s.Done(rows[0].ID); err != nil {
		t.Fatal(err)
	}
	rows, err = s.Next()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("done row must leave the outbox, got %d rows", len(rows))
	}
}

func runAuditContract(t *testing.T, s interface {
	Append(*audit.Decision) error
	Complete(id string, outcome string, voidReason string) error
	Verify() error
	Tail(n int) ([]*audit.Decision, error)
	Head() (hash []byte, length int, err error)
}) {
	t.Helper()

	// Append #1: genesis prev, assigned fields intact.
	d1 := contractDecision("01920000-0000-0000-0000-000000000001")
	if err := s.Append(d1); err != nil {
		t.Fatal(err)
	}
	if d1.Outcome != audit.OutcomePending {
		t.Fatalf("append must default outcome pending, got %s", d1.Outcome)
	}

	// Entry-hash identity pin: the identical payload against a fresh
	// memory chain must hash byte-identically — the durable chain
	// verifies with the same /verify as the embedded one.
	mem := audit.NewStore()
	ref := contractDecision(d1.ID)
	if err := mem.Append(ref); err != nil {
		t.Fatal(err)
	}
	if string(ref.EntryHash) != string(d1.EntryHash) {
		t.Fatal("entry hash diverged between backends for an identical payload")
	}

	// Duplicate id refuses.
	if err := s.Append(contractDecision(d1.ID)); err == nil {
		t.Fatal("duplicate decision id must refuse")
	}

	// Chain grows, linked and verifiable.
	d2 := contractDecision("01920000-0000-0000-0000-000000000002")
	d2.Decision = audit.DecisionDeny
	d2.Reason = audit.ReasonPolicyDeny
	if err := s.Append(d2); err != nil {
		t.Fatal(err)
	}
	if string(d2.PrevHash) != string(d1.EntryHash) {
		t.Fatal("second append must link onto the first entry")
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}
	head, length, err := s.Head()
	if err != nil {
		t.Fatal(err)
	}
	if string(head) != string(d2.EntryHash) || length != 2 {
		t.Fatalf("head: %x/%d", head, length)
	}

	// Tail returns the last n, oldest first.
	tail, err := s.Tail(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(tail) != 1 || tail[0].ID != d2.ID {
		t.Fatalf("tail(1) must be the newest row, got %s", tail[0].ID)
	}
	tail, err = s.Tail(5)
	if err != nil {
		t.Fatal(err)
	}
	if len(tail) != 2 || tail[0].ID != d1.ID || tail[1].ID != d2.ID {
		t.Fatalf("tail(5) must be oldest-first, got %d rows", len(tail))
	}

	// Completion: guarded, once.
	if err := s.Complete(d1.ID, audit.OutcomeApplied, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Complete(d1.ID, audit.OutcomeVoid, "again"); !errors.Is(err, audit.ErrConflict) {
		t.Fatalf("double completion must conflict, got %v", err)
	}
	if err := s.Complete("01920000-0000-0000-0000-00000000000f", audit.OutcomeApplied, ""); !errors.Is(err, audit.ErrNotFound) {
		t.Fatalf("unknown completion must be not-found, got %v", err)
	}
	if err := s.Complete(d2.ID, "bogus", ""); err == nil {
		t.Fatal("invalid outcome must refuse")
	}
	// The completion columns are chain-excluded: still verifiable.
	if err := s.Verify(); err != nil {
		t.Fatalf("verify after completion: %v", err)
	}
}

// The boot-recompile projection source (§5.9) must agree across backends:
// the newest allow per (subject, artifact pin) under the ACTIVE set —
// denies, other-set rows, and pinless rows never project.
func TestLatestAllowsContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) { runLatestAllows(t, audit.NewStore()) })
	t.Run("postgres", func(t *testing.T) { runLatestAllows(t, newPGAudit(t)) })
}

func runLatestAllows(t *testing.T, s interface {
	audit.AllowReader
	Append(*audit.Decision) error
}) {
	t.Helper()
	active := mustHex(contractSetHash)
	other := mustHex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")

	seed := func(id string, decision string, set []byte, subject, pin string) {
		t.Helper()
		d := contractDecision(id)
		d.Decision = decision
		d.PolicySetHash = set
		d.SubjectName = subject
		d.ArtifactDigest = pin
		if err := s.Append(d); err != nil {
			t.Fatal(err)
		}
	}
	// Older allow for (name-a, P1) superseded by a newer one.
	seed("01920000-0000-0000-0000-0000000000a1", audit.DecisionAllow, active, "name-a", "sha256:pin1")
	seed("01920000-0000-0000-0000-0000000000a2", audit.DecisionAllow, active, "name-a", "sha256:pin1")
	// Separate subject under the active set.
	seed("01920000-0000-0000-0000-0000000000b1", audit.DecisionAllow, active, "name-b", "sha256:pin2")
	// Filtered classes: other active set, non-allow, pinless allow.
	seed("01920000-0000-0000-0000-0000000000c1", audit.DecisionAllow, other, "name-a", "sha256:pin3")
	seed("01920000-0000-0000-0000-0000000000d1", audit.DecisionDeny, active, "name-b", "sha256:pin2")
	seed("01920000-0000-0000-0000-0000000000e1", audit.DecisionAllow, active, "name-c", "")

	// The distribution row is the HIGHEST-ordinal allow+pin+active-set row
	// — it is a pure audit record of the minting event and must never
	// supersede the source allow at re-derivation (else the re-served
	// bytes diverge from the original evidence.documentDigest).
	dist := contractDecision("01920000-0000-0000-0000-0000000000f1")
	dist.EvalPoint = audit.EvalRuntimeDistribution
	dist.Reason = audit.ReasonPolicyCompiled
	dist.SubjectName = "name-a"
	dist.ArtifactDigest = "sha256:pin1"
	dist.Evidence = []byte(`{"documentDigest":"sha256:deadbeef"}`)
	if err := s.Append(dist); err != nil {
		t.Fatal(err)
	}
	// Advisory allows never compile: boot must re-derive from exactly the
	// class the compile-at-allow hook fires on (enforcing deploy-admission).
	adv := contractDecision("01920000-0000-0000-0000-0000000000b2")
	adv.Advisory = true
	adv.SubjectName = "name-b"
	adv.ArtifactDigest = "sha256:pin2"
	if err := s.Append(adv); err != nil {
		t.Fatal(err)
	}
	// F-1: a sandbox-context allow is not a class the compile-at-allow
	// hook fires on either — its row never projects.
	sbx := contractDecision("01920000-0000-0000-0000-0000000000b3")
	sbx.SubjectName = "name-sbx"
	sbx.ArtifactDigest = "sha256:pin2"
	sbx.Evidence = []byte(`{"namespaceClass":"sandbox"}`)
	if err := s.Append(sbx); err != nil {
		t.Fatal(err)
	}

	rows, err := s.LatestAllows(active)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows want 2: %+v", len(rows), rows)
	}
	byID := map[string]*audit.Decision{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	if _, ok := byID["01920000-0000-0000-0000-0000000000a2"]; !ok {
		t.Error("the newest allow for (name-a, pin1) must win")
	}
	if _, ok := byID["01920000-0000-0000-0000-0000000000a1"]; ok {
		t.Error("the superseded allow must not project")
	}
	if _, ok := byID["01920000-0000-0000-0000-0000000000b1"]; !ok {
		t.Error("the (name-b, pin2) allow must project")
	}
	for _, id := range []string{
		"01920000-0000-0000-0000-0000000000c1", "01920000-0000-0000-0000-0000000000d1",
		"01920000-0000-0000-0000-0000000000e1", "01920000-0000-0000-0000-0000000000f1",
		"01920000-0000-0000-0000-0000000000b2", "01920000-0000-0000-0000-0000000000b3",
	} {
		if _, ok := byID[id]; ok {
			t.Errorf("row %s must be filtered out", id)
		}
	}
	if ws := byID["01920000-0000-0000-0000-0000000000a2"].WorkspaceID; ws != "ws" {
		t.Errorf("workspace_id must round-trip for the boot hydrate, got %q", ws)
	}
	if rows, err := s.LatestAllows(other); err != nil || len(rows) != 1 {
		t.Fatalf("other-set query: %d rows, err %v", len(rows), err)
	}
}

// A pin claimed by two distinct releases must project BOTH allow rows and
// then refuse at the Map chokepoint: the collision is detected in the
// hydrate, not collapsed away by the projection. A DISTINCT tightened to
// the artifact digest alone would silently hide the collision and serve a
// wrong-subject document (the memory+PG legs of the shared-pin pin).
func TestSharedPinProjectsAndRefuses(t *testing.T) {
	t.Run("memory", func(t *testing.T) { runSharedPin(t, audit.NewStore()) })
	t.Run("postgres", func(t *testing.T) { runSharedPin(t, newPGAudit(t)) })
}

func runSharedPin(t *testing.T, s interface {
	audit.AllowReader
	Append(*audit.Decision) error
}) {
	t.Helper()
	active := mustHex(contractSetHash)
	pin := "sha256:" + contractSetHash

	seed := func(id, name string) {
		t.Helper()
		d := contractDecision(id)
		d.SubjectName = name
		d.ArtifactDigest = pin
		if err := s.Append(d); err != nil {
			t.Fatal(err)
		}
	}
	seed("01920000-0000-0000-0000-0000000000d1", "name-c")
	seed("01920000-0000-0000-0000-0000000000d2", "name-d")

	rows, err := s.LatestAllows(active)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("both distinct-subject rows must project for a shared pin, got %d: %+v", len(rows), rows)
	}
	var in []runtimepolicy.AllowRow
	for _, r := range rows {
		if r.SubjectKind != "AgentRelease" {
			continue
		}
		in = append(in, runtimepolicy.AllowRow{
			SubjectKind: r.SubjectKind, SubjectNS: r.SubjectNS, SubjectName: r.SubjectName,
			ArtifactDigest: r.ArtifactDigest, DecisionID: r.ID, PolicySetHash: r.PolicySetHash,
			WorkspaceID: r.WorkspaceID,
		})
	}
	m := runtimepolicy.NewMap()
	if n, err := runtimepolicy.Hydrate(m, in); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if _, err := m.Get(context.Background(), pin); !errors.Is(err, runtimepolicy.ErrNotFound) {
		t.Fatal("a pin shared by two releases must refuse after the hydrate")
	}
}

// F-1 boot leg: a production allow and a sandbox allow sharing one digest
// — the sandbox row is not projected, so the chokepoint never sees a
// second claimant and the production document stays served (no
// ambiguity).
func TestSandboxSharedPinKeepsProductionServed(t *testing.T) {
	t.Run("memory", func(t *testing.T) { runSandboxSharedPin(t, audit.NewStore()) })
	t.Run("postgres", func(t *testing.T) { runSandboxSharedPin(t, newPGAudit(t)) })
}

func runSandboxSharedPin(t *testing.T, s interface {
	audit.AllowReader
	Append(*audit.Decision) error
}) {
	t.Helper()
	active := mustHex(contractSetHash)
	pin := "sha256:" + contractSetHash

	prod := contractDecision("01920000-0000-0000-0000-0000000000d3")
	prod.SubjectName = "name-prod"
	prod.ArtifactDigest = pin
	if err := s.Append(prod); err != nil {
		t.Fatal(err)
	}
	sbx := contractDecision("01920000-0000-0000-0000-0000000000d4")
	sbx.SubjectName = "name-sbx"
	sbx.ArtifactDigest = pin
	sbx.Evidence = []byte(`{"namespaceClass":"sandbox"}`)
	if err := s.Append(sbx); err != nil {
		t.Fatal(err)
	}

	rows, err := s.LatestAllows(active)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].SubjectName != "name-prod" {
		t.Fatalf("only the production row may project for the shared pin, got %+v", rows)
	}
	var in []runtimepolicy.AllowRow
	for _, r := range rows {
		if r.SubjectKind != "AgentRelease" {
			continue
		}
		in = append(in, runtimepolicy.AllowRow{
			SubjectKind: r.SubjectKind, SubjectNS: r.SubjectNS, SubjectName: r.SubjectName,
			ArtifactDigest: r.ArtifactDigest, DecisionID: r.ID, PolicySetHash: r.PolicySetHash,
			WorkspaceID: r.WorkspaceID,
		})
	}
	m := runtimepolicy.NewMap()
	if n, err := runtimepolicy.Hydrate(m, in); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if _, err := m.Get(context.Background(), pin); err != nil {
		t.Fatalf("the production pin must stay served, got %v", err)
	}
}

// A sandbox NEWEST for a (subject, pin) group drops the group entirely:
// no fallback to the older production allow behind it (the live hook
// would not have compiled from that older row either — re-served bytes
// would diverge from the recorded documentDigest).
func TestSandboxNewestDropsGroup(t *testing.T) {
	t.Run("memory", func(t *testing.T) { runSandboxNewestDrops(t, audit.NewStore()) })
	t.Run("postgres", func(t *testing.T) { runSandboxNewestDrops(t, newPGAudit(t)) })
}

func runSandboxNewestDrops(t *testing.T, s interface {
	audit.AllowReader
	Append(*audit.Decision) error
}) {
	t.Helper()
	active := mustHex(contractSetHash)
	pin := "sha256:" + contractSetHash

	prod := contractDecision("01920000-0000-0000-0000-0000000000d5")
	prod.SubjectName = "name-a"
	prod.ArtifactDigest = pin
	if err := s.Append(prod); err != nil {
		t.Fatal(err)
	}
	sbx := contractDecision("01920000-0000-0000-0000-0000000000d6")
	sbx.SubjectName = "name-a"
	sbx.ArtifactDigest = pin
	sbx.Evidence = []byte(`{"namespaceClass":"sandbox"}`)
	if err := s.Append(sbx); err != nil {
		t.Fatal(err)
	}

	if rows, err := s.LatestAllows(active); err != nil || len(rows) != 0 {
		t.Fatalf("a sandbox newest must drop its group without fallback, got %d rows err %v", len(rows), err)
	}
}

// A no-rules allow carries nil RuleIDs/PolicyIDs (Engine.PolicyIDs(nil) is
// nil). pgx encodes nil []string as SQL NULL, which the NOT NULL text[]
// columns refuse — so the live cluster denied every allow with "audit write
// failed; denying fail-closed (S2.7)". Append must canonicalize nil to empty
// before hashing; the hash is unchanged (stringsToAny maps nil and empty to
// the same []any{}), but the stored arrays are '{}' and round-trip as empty
// non-nil slices.
func TestAuditContractNilRuleIDs(t *testing.T) {
	s := newPGAudit(t)

	d := contractDecision("01920000-0000-0000-0000-0000000000e9")
	d.RuleIDs = nil
	d.PolicyIDs = nil
	if err := s.Append(d); err != nil {
		t.Fatalf("append with nil rule/policy ids must succeed, got %v", err)
	}
	if d.RuleIDs == nil || d.PolicyIDs == nil {
		t.Fatalf("Append must canonicalize nil slices to empty, got %#v/%#v", d.RuleIDs, d.PolicyIDs)
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify after nil-id append: %v", err)
	}

	// The read side must yield empty (non-nil) arrays — the projection's
	// ruleIds must serialize as [] rather than null.
	tail, err := s.Tail(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(tail) != 1 {
		t.Fatalf("tail: got %d rows", len(tail))
	}
	got := tail[0]
	if got.RuleIDs == nil || len(got.RuleIDs) != 0 {
		t.Fatalf("stored rule_ids must be empty non-nil, got %#v", got.RuleIDs)
	}
	if got.PolicyIDs == nil || len(got.PolicyIDs) != 0 {
		t.Fatalf("stored policy_ids must be empty non-nil, got %#v", got.PolicyIDs)
	}
	if proj := got.Project(); proj.RuleIDs == nil || len(proj.RuleIDs) != 0 {
		t.Fatalf("projection ruleIds must be [], got %#v", proj.RuleIDs)
	}

	// Nil and explicit-empty must hash identically: the canonicalization is
	// storage-only, not a payload change.
	mem := audit.NewStore()
	ref := contractDecision(d.ID)
	ref.RuleIDs = nil
	ref.PolicyIDs = nil
	if err := mem.Append(ref); err != nil {
		t.Fatal(err)
	}
	if string(ref.EntryHash) != string(got.EntryHash) {
		t.Fatal("nil and empty id slices must hash identically")
	}

	// A second append with explicit empty slices also succeeds and chains.
	d2 := contractDecision("01920000-0000-0000-0000-0000000000ea")
	d2.RuleIDs = []string{}
	d2.PolicyIDs = []string{}
	if err := s.Append(d2); err != nil {
		t.Fatalf("append with explicit empty ids must succeed, got %v", err)
	}
	if string(d2.PrevHash) != string(d.EntryHash) {
		t.Fatal("second append must link onto the first")
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify after second append: %v", err)
	}
}
