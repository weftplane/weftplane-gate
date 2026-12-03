package runtimepolicy

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/weftplane/weftplane-gate/internal/audit"
)

func TestMapMissThenHit(t *testing.T) {
	m := NewMap()
	if _, err := m.Get(context.Background(), "sha256:aa"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v want ErrNotFound", err)
	}
	m.Put("sha256:aa", []byte(`{"schema":"wfpolicy/v1"}`), "ai-agents/hello-sre")
	doc, err := m.Get(context.Background(), "sha256:aa")
	if err != nil {
		t.Fatal(err)
	}
	if string(doc) != `{"schema":"wfpolicy/v1"}` {
		t.Fatalf("doc %q", doc)
	}
	m.Reset()
	if _, err := m.Get(context.Background(), "sha256:aa"); !errors.Is(err, ErrNotFound) {
		t.Fatal("Reset must invalidate")
	}
}

func TestHydrateInstallsAndOverwrites(t *testing.T) {
	m := NewMap()
	setHash := []byte(strings.Repeat("cd", 16))
	row := AllowRow{
		SubjectKind:    "AgentRelease",
		SubjectNS:      "ai-agents",
		SubjectName:    "hello-sre",
		ArtifactDigest: "sha256:" + strings.Repeat("11", 32),
		DecisionID:     "0192hydrate",
		PolicySetHash:  setHash,
		WorkspaceID:    "acme-robotics",
	}
	n, err := Hydrate(m, []AllowRow{row})
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	doc, err := m.Get(context.Background(), row.ArtifactDigest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), `"releaseDigest":"`+row.ArtifactDigest+`"`) {
		t.Fatalf("doc not keyed to the pin: %s", doc)
	}
	if !strings.Contains(string(doc), `"decisionId":"0192hydrate"`) {
		t.Fatalf("doc missing the decision linkage: %s", doc)
	}
	if !strings.Contains(string(doc), `"policySetHash":"sha256:`+hex.EncodeToString(setHash)+`"`) {
		t.Fatalf("doc missing the set hash: %s", doc)
	}
	if !strings.Contains(string(doc), `"workspace_id":"acme-robotics"`) {
		t.Fatalf("doc missing the row's workspace attribution: %s", doc)
	}
	// A newer allow row (latest-wins upsert) overwrites in place.
	row.DecisionID = "0192newer"
	if n, err := Hydrate(m, []AllowRow{row}); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	doc, _ = m.Get(context.Background(), row.ArtifactDigest)
	if !strings.Contains(string(doc), `"decisionId":"0192newer"`) {
		t.Fatal("latest allow must win")
	}
}

func TestHydrateErrorOnUncompilableRow(t *testing.T) {
	m := NewMap()
	_, err := Hydrate(m, []AllowRow{{SubjectKind: "AgentDefinition", ArtifactDigest: "sha256:aa", PolicySetHash: []byte("s"), DecisionID: "d"}})
	if err == nil {
		t.Fatal("out-of-scope kind must fail the hydrate")
	}
}

// A shared artifact pin (two releases on one digest) DENIES on
// collision: any served document would bind a wrong releaseRef and
// workspace to one of the subjects, so the pin refuses for every
// claimant — boot hydrate and compile-at-allow go through the same
// Claim chokepoint.
func TestSharedPinDeniesOnCollision(t *testing.T) {
	m := NewMap()
	pin := "sha256:" + strings.Repeat("44", 32)
	setHash := []byte(strings.Repeat("ab", 16))
	rows := []AllowRow{
		{SubjectKind: "AgentRelease", SubjectNS: "team-a", SubjectName: "rel-a",
			ArtifactDigest: pin, DecisionID: "0192a", PolicySetHash: setHash, WorkspaceID: "ws-a"},
		{SubjectKind: "AgentRelease", SubjectNS: "team-b", SubjectName: "rel-b",
			ArtifactDigest: pin, DecisionID: "0192b", PolicySetHash: setHash, WorkspaceID: "ws-b"},
	}
	// Boot leg: the first row installs, the second claim collides the pin
	// — the ambiguous pin refuses despite the installed document.
	if n, err := Hydrate(m, rows); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if _, err := m.Get(context.Background(), pin); !errors.Is(err, ErrNotFound) {
		t.Fatalf("shared pin must refuse, got %v", err)
	}
	// Runtime leg through the same chokepoint: a second distinct claimant
	// collides an already-serving pin, refusing it retroactively.
	runtime := NewMap()
	runtime.Put(pin, []byte(`{}`), "team-a/rel-a")
	if _, err := runtime.Get(context.Background(), pin); err != nil {
		t.Fatalf("single-claimant pin serves: %v", err)
	}
	if runtime.Claim(pin, "team-b/rel-b") {
		t.Fatal("the second claimant must be refused")
	}
	if _, err := runtime.Get(context.Background(), pin); !errors.Is(err, ErrNotFound) {
		t.Fatal("the pin must refuse for every claimant after the collision")
	}
	if runtime.Claim(pin, "team-a/rel-a") {
		t.Fatal("the original claimant is refused too once ambiguous")
	}
}

// A superseding allow for the SAME subject is not a collision — the
// document keeps serving with its attribution.
func TestSameSubjectSupersedeKeepsServing(t *testing.T) {
	m := NewMap()
	pin := "sha256:" + strings.Repeat("55", 32)
	rows := []AllowRow{
		{SubjectKind: "AgentRelease", SubjectNS: "team-a", SubjectName: "rel-a",
			ArtifactDigest: pin, DecisionID: "0192old", PolicySetHash: []byte("s1"), WorkspaceID: "ws-a"},
		{SubjectKind: "AgentRelease", SubjectNS: "team-a", SubjectName: "rel-a",
			ArtifactDigest: pin, DecisionID: "0192new", PolicySetHash: []byte("s1"), WorkspaceID: "ws-a"},
	}
	if n, err := Hydrate(m, rows); err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	doc, err := m.Get(context.Background(), pin)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), `"workspace_id":"ws-a"`) {
		t.Fatalf("same-subject supersede must keep attribution: %s", doc)
	}
	if !strings.Contains(string(doc), `"decisionId":"0192new"`) {
		t.Fatalf("latest-wins still applies: %s", doc)
	}
}

func TestMapClaimDenyOnCollision(t *testing.T) {
	m := NewMap()
	if !m.Claim("sha256:aa", "ns/a") {
		t.Fatal("an unowned pin is claimable")
	}
	if !m.Claim("sha256:aa", "ns/a") {
		t.Fatal("the owner may re-claim")
	}
	if m.Claim("sha256:aa", "ns/b") {
		t.Fatal("a second distinct subject must be refused")
	}
	if _, err := m.Get(context.Background(), "sha256:aa"); !errors.Is(err, ErrNotFound) {
		t.Fatal("a collided pin refuses even with a doc installed")
	}
	m.Reset()
	if !m.Claim("sha256:aa", "ns/b") {
		t.Fatal("Reset must clear ownership and collision")
	}
}

// TestBootRehydrateRoundTrip runs the boot sequence against a real
// decision chain: seed allows → LatestAllows → the cmd/gate conversion
// (AgentRelease filter) → Hydrate → serve. Pins the field mapping and
// the v1 scope filter at the seam where the projection is built.
func TestBootRehydrateRoundTrip(t *testing.T) {
	chain := audit.NewStore()
	setHash := []byte(strings.Repeat("ef", 16))
	allow := func(kind, pin, id string) string {
		t.Helper()
		d := &audit.Decision{
			EvalPoint: audit.EvalDeployAdmission, Decision: audit.DecisionAllow,
			Reason: audit.ReasonBaseline, PolicySetHash: setHash, RequestID: id,
			SubjectKind: kind, SubjectNS: "ai-agents", SubjectName: "hello-sre",
			ArtifactDigest: pin, WorkspaceID: "acme-robotics",
		}
		if err := chain.Append(d); err != nil {
			t.Fatal(err)
		}
		return d.ID
	}
	pin := "sha256:" + strings.Repeat("22", 32)
	wantID := allow("AgentRelease", pin, "0192boot")
	allow("MCPArtifact", "sha256:"+strings.Repeat("33", 32), "0192skip")

	rows, err := chain.LatestAllows(setHash)
	if err != nil {
		t.Fatal(err)
	}
	var in []AllowRow
	for _, r := range rows {
		if r.SubjectKind != "AgentRelease" {
			continue
		}
		in = append(in, AllowRow{
			SubjectKind: r.SubjectKind, SubjectNS: r.SubjectNS, SubjectName: r.SubjectName,
			ArtifactDigest: r.ArtifactDigest, DecisionID: r.ID, PolicySetHash: r.PolicySetHash,
			WorkspaceID: r.WorkspaceID,
		})
	}
	m := NewMap()
	if n, err := Hydrate(m, in); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	doc, err := m.Get(context.Background(), pin)
	if err != nil {
		t.Fatal(err)
	}
	// Simulated restart: a fresh map re-derived from the same rows must
	// serve byte-identical bytes — the original compile row's
	// evidence.documentDigest stays matching (§5.9 linkage invariant).
	restarted := NewMap()
	if n, err := Hydrate(restarted, in); err != nil || n != 1 {
		t.Fatalf("restart n=%d err=%v", n, err)
	}
	doc2, err := restarted.Get(context.Background(), pin)
	if err != nil {
		t.Fatal(err)
	}
	if string(doc) != string(doc2) {
		t.Fatal("boot re-derivation must be deterministic across restarts")
	}
	for _, want := range []string{
		`"decisionId":"` + wantID + `"`,
		`"policySetHash":"sha256:` + hex.EncodeToString(setHash) + `"`,
		`"releaseDigest":"` + pin + `"`,
		`"workspace_id":"acme-robotics"`,
	} {
		if !strings.Contains(string(doc), want) {
			t.Errorf("doc missing %s: %s", want, doc)
		}
	}
	if _, err := m.Get(context.Background(), "sha256:"+strings.Repeat("33", 32)); !errors.Is(err, ErrNotFound) {
		t.Error("out-of-scope allow must not compile")
	}
}

// TestSandboxPartitionServesAndShadows: the sandbox partition serves when
// no production doc exists, and a production install wins the key — the
// exact-digest-collision posture the §5.10 safety ruling requires.
func TestSandboxPartitionServesAndShadows(t *testing.T) {
	m := NewMap()
	sandbox := []byte(`{"class":"sandbox"}`)
	m.PutSandbox("sha256:aa", sandbox)
	doc, err := m.Get(context.Background(), "sha256:aa")
	if err != nil || string(doc) != string(sandbox) {
		t.Fatalf("sandbox doc must serve, got %q err=%v", doc, err)
	}
	prod := []byte(`{"class":"production"}`)
	m.Put("sha256:aa", prod, "ai-agents/hello-sre")
	doc, err = m.Get(context.Background(), "sha256:aa")
	if err != nil || string(doc) != string(prod) {
		t.Fatalf("production must win the key on exact collision, got %q err=%v", doc, err)
	}
}

// TestSandboxPutNeverClaims: sandbox compiles — any number, on any digest
// — never mark a production pin ambiguous. After two sandbox installs on
// a digest, a production release still claims it cleanly (the F-1
// guarantee, exercised from the store side).
func TestSandboxPutNeverClaims(t *testing.T) {
	m := NewMap()
	m.PutSandbox("sha256:aa", []byte(`{"run":"a"}`))
	m.PutSandbox("sha256:aa", []byte(`{"run":"b"}`))
	if !m.Claim("sha256:aa", "ai-agents/hello-sre") {
		t.Fatal("sandbox installs must not touch the claim ledger")
	}
	m.Put("sha256:aa", []byte(`{"class":"production"}`), "ai-agents/hello-sre")
	doc, err := m.Get(context.Background(), "sha256:aa")
	if err != nil || string(doc) != `{"class":"production"}` {
		t.Fatalf("the production doc must serve unambiguously, got %q err=%v", doc, err)
	}
}

// TestProductionCollisionDeniesSandboxToo: a digest two distinct
// production releases claimed refuses for EVERYONE — a sandbox document
// on the same digest must not become the ambiguity bypass.
func TestProductionCollisionDeniesSandboxToo(t *testing.T) {
	m := NewMap()
	m.PutSandbox("sha256:aa", []byte(`{"class":"sandbox"}`))
	if !m.Claim("sha256:aa", "ns-a/rel-a") || m.Claim("sha256:aa", "ns-b/rel-b") {
		t.Fatal("want the second claim refused")
	}
	if _, err := m.Get(context.Background(), "sha256:aa"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a production-collided digest must refuse even with a sandbox doc, got %v", err)
	}
}

// TestHydrateSupersedesSandboxDoc: the boot re-derivation reinstalls the
// production document over a same-digest sandbox doc — restart-stable
// production precedence.
func TestHydrateSupersedesSandboxDoc(t *testing.T) {
	pin := "sha256:" + strings.Repeat("44", 32)
	chain := audit.NewStore()
	setHash := []byte(strings.Repeat("ef", 16))
	d := &audit.Decision{
		EvalPoint: audit.EvalDeployAdmission, Decision: audit.DecisionAllow,
		Reason: audit.ReasonBaseline, PolicySetHash: setHash, RequestID: "0192boot",
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "hello-sre",
		ArtifactDigest: pin, WorkspaceID: "acme-robotics",
	}
	if err := chain.Append(d); err != nil {
		t.Fatal(err)
	}
	rows, err := chain.LatestAllows(setHash)
	if err != nil {
		t.Fatal(err)
	}
	var in []AllowRow
	for _, r := range rows {
		if r.SubjectKind != "AgentRelease" {
			continue
		}
		in = append(in, AllowRow{
			SubjectKind: r.SubjectKind, SubjectNS: r.SubjectNS, SubjectName: r.SubjectName,
			ArtifactDigest: r.ArtifactDigest, DecisionID: r.ID, PolicySetHash: r.PolicySetHash,
			WorkspaceID: r.WorkspaceID,
		})
	}
	m := NewMap()
	m.PutSandbox(pin, []byte(`{"class":"sandbox"}`))
	if _, err := Hydrate(m, in); err != nil {
		t.Fatal(err)
	}
	doc, err := m.Get(context.Background(), pin)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), `"workspace_id":"acme-robotics"`) {
		t.Fatalf("boot re-derivation must supersede the sandbox doc, got %s", doc)
	}
}

// TestResetClearsSandboxPartition: the activation invalidation wipes both
// partitions — a stale sandbox doc must never survive a refresh.
func TestResetClearsSandboxPartition(t *testing.T) {
	m := NewMap()
	m.PutSandbox("sha256:aa", []byte(`{"class":"sandbox"}`))
	m.Reset()
	if _, err := m.Get(context.Background(), "sha256:aa"); !errors.Is(err, ErrNotFound) {
		t.Fatal("Reset must invalidate the sandbox partition")
	}
}
