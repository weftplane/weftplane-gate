package audit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func validDecision() *Decision {
	return &Decision{
		Time:           time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC),
		EvalPoint:      EvalDeployAdmission,
		Decision:       DecisionDeny,
		RuleIDs:        []string{"gate.signing.require-cosign"},
		PolicySetHash:  []byte{1, 2, 3},
		RequestID:      "req_test_1",
		SubjectKind:    "AgentRelease",
		SubjectNS:      "ai-agents",
		SubjectName:    "sre-assistant-prod",
		ArtifactDigest: "sha256:" + strings.Repeat("a", 64),
		WorkspaceID:    "acme",
		Evidence:       []byte(`{"cosign":"untrusted","scanAgeHours":9}`),
		Reason:         ReasonPolicyDeny,
	}
}

func TestChainGenesisAndLink(t *testing.T) {
	s := NewStore()
	h, n, _ := s.Head()
	if n != 0 {
		t.Fatalf("fresh store length = %d, want 0", n)
	}
	for i := 0; i < 3; i++ {
		d := validDecision()
		if err := s.Append(d); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	h, n, _ = s.Head()
	if n != 3 {
		t.Fatalf("length = %d, want 3", n)
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}
	rows, _ := s.Tail(3)
	first := rows[0]
	if first.PrevHash == nil || len(first.PrevHash) != 32 {
		t.Fatalf("first prev_hash len = %d, want 32", len(first.PrevHash))
	}
	for _, b := range first.PrevHash {
		if b != 0 {
			t.Fatal("first prev_hash is not genesis zeros")
		}
	}
	for i := 1; i < len(rows); i++ {
		if string(rows[i].PrevHash) != string(rows[i-1].EntryHash) {
			t.Fatalf("row %d does not link to row %d", i, i-1)
		}
	}
	if string(h) != string(rows[2].EntryHash) {
		t.Fatal("head is not the last entry hash")
	}
}

func TestTamperDetection(t *testing.T) {
	s := NewStore()
	if err := s.Append(validDecision()); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(validDecision()); err != nil {
		t.Fatal(err)
	}
	// Flip a hashed column on row 0 (§8 tamper test).
	s.decisions[0].Decision = DecisionAllow
	if err := s.Verify(); err == nil {
		t.Fatal("Verify passed after tampering decision")
	}

	// Linkage tamper: restore decision, break prev_hash.
	s.decisions[0].Decision = DecisionDeny
	s.decisions[1].PrevHash[0] ^= 0xff
	if err := s.Verify(); err == nil {
		t.Fatal("Verify passed after prev_hash tamper")
	}
}

func TestCompletionDoesNotInvalidateChain(t *testing.T) {
	s := NewStore()
	d := validDecision()
	if err := s.Append(d); err != nil {
		t.Fatal(err)
	}
	if err := s.Complete(d.ID, OutcomeApplied, ""); err != nil {
		t.Fatalf("complete: %v", err)
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify after completion: %v", err)
	}
	if d.Outcome != OutcomeApplied || d.CompletedAt == nil {
		t.Fatal("completion columns not applied")
	}
	// Double completion is a conflict; void on a completed row is refused.
	if err := s.Complete(d.ID, OutcomeVoid, "superseded"); err != ErrConflict {
		t.Fatalf("second complete err = %v, want ErrConflict", err)
	}
}

func TestAppendValidation(t *testing.T) {
	s := NewStore()

	d := validDecision()
	d.EvalPoint = "nonsense"
	if err := s.Append(d); err == nil {
		t.Error("accepted invalid eval_point")
	}

	d = validDecision()
	d.Reason = "because"
	if err := s.Append(d); err == nil {
		t.Error("accepted invalid reason")
	}

	d = validDecision()
	d.Evidence = []byte(`{"age":1.5}`)
	if err := s.Append(d); err == nil {
		t.Error("accepted float evidence")
	}

	d = validDecision()
	d.RequestID = ""
	if err := s.Append(d); err == nil {
		t.Error("accepted empty request_id")
	}
}

func TestAppendNormalizesEvidence(t *testing.T) {
	s := NewStore()
	d := validDecision()
	d.Evidence = []byte(`{"b":1,"a":2}`)
	if err := s.Append(d); err != nil {
		t.Fatal(err)
	}
	if string(d.Evidence) != `{"a":2,"b":1}` {
		t.Fatalf("evidence not normalized: %s", d.Evidence)
	}
	// The stored evidence is what verifies against the chain.
	if err := s.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestByIDAndMissing(t *testing.T) {
	s := NewStore()
	d := validDecision()
	if err := s.Append(d); err != nil {
		t.Fatal(err)
	}
	got, err := s.ByID(d.ID)
	if err != nil || got.ID != d.ID {
		t.Fatalf("ByID: %v", err)
	}
	if _, err := s.ByID("00000000-0000-7000-8000-000000000000"); err != ErrNotFound {
		t.Fatalf("missing lookup err = %v, want ErrNotFound", err)
	}
}

func TestWriteAheadContract(t *testing.T) {
	// A failed append must leave the store unchanged: the caller denies with
	// fail-closed-audit and the chain head is untouched.
	s := NewStore()
	if err := s.Append(validDecision()); err != nil {
		t.Fatal(err)
	}
	_, n, _ := s.Head()
	bad := validDecision()
	bad.EvalPoint = EvalPublish
	bad.Decision = "nope"
	if err := s.Append(bad); err == nil {
		t.Fatal("append accepted an invalid decision")
	}
	_, n2, _ := s.Head()
	if n2 != n {
		t.Fatalf("head length changed on failed append: %d -> %d", n, n2)
	}
}

func TestUUIDv7Shape(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		u := NewUUIDv7()
		if seen[u] {
			t.Fatalf("duplicate uuid %s", u)
		}
		seen[u] = true
		if len(u) != 36 || u[8] != '-' || u[13] != '-' || u[18] != '-' || u[23] != '-' {
			t.Fatalf("malformed uuid %s", u)
		}
		if u[14] != '7' {
			t.Fatalf("version nibble = %c, want 7", u[14])
		}
		if !strings.ContainsRune("89ab", rune(u[19])) {
			t.Fatalf("variant nibble = %c, want 8/9/a/b", u[19])
		}
	}
}

func TestProjectionShape(t *testing.T) {
	s := NewStore()
	d := validDecision()
	if err := s.Append(d); err != nil {
		t.Fatal(err)
	}
	p := d.Project()
	blob, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"decisionId", "evalPoint", "decision", "ruleIds", "policySetHash", "requestId", "subject", "evidence", "reason", "entryHash", "prevHash"} {
		if !strings.Contains(string(blob), `"`+key+`"`) {
			t.Errorf("projection missing %s", key)
		}
	}
	if !strings.HasPrefix(p.EntryHash, "sha256:") || !strings.HasPrefix(p.PolicySetHash, "sha256:") {
		t.Error("hashes must render as sha256:-prefixed hex")
	}
}
