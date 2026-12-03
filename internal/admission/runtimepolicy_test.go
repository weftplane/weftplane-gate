package admission

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/runtimepolicy"
)

// awaitCond polls unbounded async work (the compile hook is a bare
// goroutine, like the condition fan-out) with a generous deadline —
// -race runs of four packages in parallel can stall a goroutine for
// seconds, and CI is slower still.
func awaitCond(cond func() bool) bool {
	for i := 0; i < 2500; i++ {
		if cond() {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return false
}

func TestCompileAtAllowMintsDocumentAndRow(t *testing.T) {
	g, store, _, _ := testGate(t)
	docs := runtimepolicy.NewMap()
	g.PolicyDocs = docs

	env := postAdmission(t, g, admissionBody("alice"))
	if env.Response == nil || !env.Response.Allowed {
		t.Fatalf("want allow, got %+v", env)
	}
	// Filter to non-distribution rows: the async compile may land its own
	// row at any moment, and mustTail returns ALL rows unfiltered.
	var src *audit.Decision
	for _, r := range mustTail(t, store, 10) {
		if r.EvalPoint == audit.EvalRuntimeDistribution {
			continue
		}
		if src != nil {
			t.Fatal("more than one non-distribution row")
		}
		src = r
	}
	if src == nil {
		t.Fatal("no D8 allow row")
	}

	var doc []byte
	if !awaitCond(func() bool {
		d, err := docs.Get(context.Background(), testDigest)
		if err == nil {
			doc = d
			return true
		}
		return false
	}) {
		t.Fatal("the artifact pin was not served after the allow")
	}
	var parsed map[string]any
	if err := json.Unmarshal(doc, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["releaseDigest"] != testDigest {
		t.Errorf("releaseDigest %v want the CR-observed pin", parsed["releaseDigest"])
	}
	if parsed["decisionId"] != src.ID {
		t.Errorf("decisionId %v want the source allow %s", parsed["decisionId"], src.ID)
	}
	if parsed["policySetHash"] != "sha256:"+hex.EncodeToString(src.PolicySetHash) {
		t.Errorf("policySetHash %v want the row's set hash", parsed["policySetHash"])
	}
	// Attribution rides the same eval: present only when known, and then
	// exactly the source row's workspace.
	if ws, ok := parsed["workspace_id"]; ok && ws != src.WorkspaceID {
		t.Errorf("workspace_id %v want the source row's %q", ws, src.WorkspaceID)
	}
	if _, ok := parsed["workspace_id"]; !ok && src.WorkspaceID != "" {
		t.Errorf("workspace omitted but the source row carries %q", src.WorkspaceID)
	}

	var row *audit.Decision
	if !awaitCond(func() bool {
		for _, r := range mustTail(t, store, 10) {
			if r.EvalPoint == audit.EvalRuntimeDistribution {
				row = r
				return true
			}
		}
		return false
	}) {
		t.Fatal("no runtime-distribution row after the compile")
	}
	if row.Decision != audit.DecisionAllow || row.Reason != audit.ReasonPolicyCompiled {
		t.Errorf("row = %s/%s", row.Decision, row.Reason)
	}
	if row.ArtifactDigest != testDigest || row.SubjectName != src.SubjectName {
		t.Errorf("row meta: %+v", row)
	}
	if row.RequestID != src.ID {
		t.Errorf("requestId %q want the source decision id %s", row.RequestID, src.ID)
	}
	var evidence map[string]any
	if err := json.Unmarshal(row.Evidence, &evidence); err != nil {
		t.Fatal(err)
	}
	if evidence["sourceDecisionId"] != src.ID {
		t.Errorf("evidence linkage %v", evidence)
	}
	if dg, ok := evidence["documentDigest"].(string); !ok || dg != runtimepolicy.DocumentDigest(doc) {
		t.Errorf("documentDigest %v want %s", evidence["documentDigest"], runtimepolicy.DocumentDigest(doc))
	}
	if err := store.Verify(); err != nil {
		t.Fatalf("chain after the compile row: %v", err)
	}
}

func TestCompileHookSkipsWhenNoMap(t *testing.T) {
	g, store, _, _ := testGate(t)
	env := postAdmission(t, g, admissionBody("alice"))
	if env.Response == nil || !env.Response.Allowed {
		t.Fatalf("want allow, got %+v", env)
	}
	time.Sleep(50 * time.Millisecond)
	for _, r := range mustTail(t, store, 10) {
		if r.EvalPoint == audit.EvalRuntimeDistribution {
			t.Fatal("no map, no distribution row")
		}
	}
}

// Advisory allows never compile (M1-fork mutation gap): the hook's
// !ev.Advisory guard is load-bearing — an advisory publish allow carries
// the same pin and would otherwise mint attribution outside an enforcing
// deploy-admission.
func TestCompileHookSkipsAdvisory(t *testing.T) {
	g, store, _, _ := testGate(t)
	docs := runtimepolicy.NewMap()
	g.PolicyDocs = docs
	v, err := g.run(context.Background(), &Evaluation{
		EvalPoint:  audit.EvalPublish,
		Advisory:   true,
		Kind:       "AgentRelease",
		Subject:    audit.Subject{Kind: "AgentRelease", Namespace: "ai-agents", Name: "hello-sre"},
		Username:   "alice",
		Repo:       testRepo,
		Digest:     testDigest,
		SpecDigest: testDigest,
		Object:     json.RawMessage(`{"metadata":{"annotations":{"weftplane.io/digest":"` + testDigest + `"}}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow {
		t.Fatalf("want the advisory allow, got %s (%s)", v.Decision, v.Reason)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := docs.Get(context.Background(), testDigest); err == nil {
		t.Fatal("advisory allow must not mint a document")
	}
	for _, r := range mustTail(t, store, 10) {
		if r.EvalPoint == audit.EvalRuntimeDistribution {
			t.Fatal("advisory allow must not record a distribution row")
		}
	}
}

func TestCompilePolicyRefusesOutOfScopeAndPinless(t *testing.T) {
	g, store, _, _ := testGate(t)
	docs := runtimepolicy.NewMap()
	g.PolicyDocs = docs
	v := &Verdict{Decision: audit.DecisionAllow, DecisionID: "0192src", PolicySetHash: "sha256:aa"}

	// Out-of-scope kind: Compile refuses, nothing lands anywhere.
	g.compilePolicy(&Evaluation{Kind: "AgentDefinition", Digest: "sha256:bb",
		Subject: audit.Subject{Kind: "AgentDefinition"}}, v)
	// Pinless: refused the same way.
	g.compilePolicy(&Evaluation{Kind: "AgentRelease", Digest: "",
		Subject: audit.Subject{Kind: "AgentRelease"}}, v)

	time.Sleep(50 * time.Millisecond)
	if _, err := docs.Get(context.Background(), "sha256:bb"); err == nil {
		t.Fatal("out-of-scope kind must not compile")
	}
	if _, err := docs.Get(context.Background(), ""); err == nil {
		t.Fatal("pinless must not compile")
	}
	for _, r := range mustTail(t, store, 10) {
		if r.EvalPoint == audit.EvalRuntimeDistribution {
			t.Fatal("no distribution row may land for a refused compile")
		}
	}
}

// A pin claimed by a second distinct release denies on collision: the
// hook mints nothing, records no row, and the previously-served document
// refuses retroactively (runtime leg of the Claim chokepoint).
func TestCompilePolicyRefusesSharedPin(t *testing.T) {
	g, store, _, _ := testGate(t)
	docs := runtimepolicy.NewMap()
	g.PolicyDocs = docs
	docs.Put(testDigest, []byte(`{"earlier":"a"}`), "other-ns/other-release")
	v := &Verdict{Decision: audit.DecisionAllow, DecisionID: "0192src", PolicySetHash: "sha256:aa"}

	g.compilePolicy(&Evaluation{Kind: "AgentRelease", Digest: testDigest,
		Subject: audit.Subject{Kind: "AgentRelease", Namespace: "ns-b", Name: "rel-b"}, Workspace: "ws-b"}, v)

	if _, err := docs.Get(context.Background(), testDigest); !errors.Is(err, runtimepolicy.ErrNotFound) {
		t.Fatalf("the collided pin must refuse, got %v", err)
	}
	for _, r := range mustTail(t, store, 10) {
		if r.EvalPoint == audit.EvalRuntimeDistribution {
			t.Fatal("no distribution row for a collision-refused compile")
		}
	}
}

// F-1: a sandbox-context allow never participates in the pin claim. A
// production release's document for the shared digest stays served and
// unambiguous — the sandbox allow is a second subject on the pin, yet the
// claim never sees it — and the admission decision itself is unchanged.
func TestCompileHookSkipsSandboxAllow(t *testing.T) {
	g, store, _, _ := testGate(t)
	docs := runtimepolicy.NewMap()
	g.PolicyDocs = docs
	docs.Put(testDigest, []byte(`{"earlier":"production"}`), "prod-ns/prod-release")
	ns := &StubNamespaces{Class: true}
	g.Namespaces = ns
	v, err := g.run(context.Background(), &Evaluation{
		EvalPoint:  audit.EvalDeployAdmission,
		Kind:       "AgentRelease",
		Subject:    audit.Subject{Kind: "AgentRelease", Namespace: "ai-agents", Name: "hello-sre"},
		Username:   "alice",
		Repo:       testRepo,
		Digest:     testDigest,
		SpecDigest: testDigest,
		Object:     json.RawMessage(`{"metadata":{"annotations":{"weftplane.io/digest":"` + testDigest + `"}}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow {
		t.Fatalf("the admission decision is unchanged, got %s (%s)", v.Decision, v.Reason)
	}
	if len(ns.Asked) == 0 {
		t.Fatal("the namespace class was not consulted; the guard would be vacuous")
	}
	time.Sleep(50 * time.Millisecond)
	doc, err := docs.Get(context.Background(), testDigest)
	if err != nil {
		t.Fatalf("the production pin must stay served and unambiguous, got %v", err)
	}
	if string(doc) != `{"earlier":"production"}` {
		t.Fatalf("the production document must be untouched, got %s", doc)
	}
	for _, r := range mustTail(t, store, 10) {
		if r.EvalPoint == audit.EvalRuntimeDistribution {
			t.Fatal("a sandbox allow must not record a distribution row")
		}
	}
}

// Mirror: a sandbox-context allow alone writes nothing into the ledger —
// no claim, no served document, no distribution row (ephemeral, never
// poisons the production pin ledger).
func TestSandboxAllowAloneWritesNothing(t *testing.T) {
	g, store, _, _ := testGate(t)
	docs := runtimepolicy.NewMap()
	g.PolicyDocs = docs
	g.Namespaces = &StubNamespaces{Class: true}
	v, err := g.run(context.Background(), &Evaluation{
		EvalPoint:  audit.EvalDeployAdmission,
		Kind:       "AgentRelease",
		Subject:    audit.Subject{Kind: "AgentRelease", Namespace: "ai-agents", Name: "hello-sre"},
		Username:   "alice",
		Repo:       testRepo,
		Digest:     testDigest,
		SpecDigest: testDigest,
		Object:     json.RawMessage(`{"metadata":{"annotations":{"weftplane.io/digest":"` + testDigest + `"}}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow {
		t.Fatalf("want the sandbox allow, got %s (%s)", v.Decision, v.Reason)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := docs.Get(context.Background(), testDigest); !errors.Is(err, runtimepolicy.ErrNotFound) {
		t.Fatalf("a sandbox allow must not mint a served document, got %v", err)
	}
	for _, r := range mustTail(t, store, 10) {
		if r.EvalPoint == audit.EvalRuntimeDistribution {
			t.Fatal("no distribution row for a sandbox allow")
		}
	}
}

const sandboxDigest = "sha256:ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"

// sandboxDefinitionObject is the materialized run definition: the inline
// definition rides the spec (the operator's convention) and the digest
// rides the sandbox-digest annotation — NOT a pin, which would flip the
// digestless-definition baseline to deny.
func sandboxDefinitionObject(digest, provider, model string) json.RawMessage {
	anns := map[string]any{}
	if digest != "" {
		anns["weftplane.io/sandbox-digest"] = digest
	}
	spec := map[string]any{"instructions": map[string]any{"inline": "You are a sandbox agent."}}
	if provider != "" || model != "" {
		spec["modelProfile"] = map[string]any{"provider": provider, "model": model}
	}
	obj := map[string]any{"metadata": map[string]any{"annotations": anns}, "spec": spec}
	raw, _ := json.Marshal(obj)
	return raw
}

func sandboxDefinitionEval(digest, provider, model string) *Evaluation {
	return &Evaluation{
		EvalPoint: audit.EvalDeployAdmission,
		Kind:      "AgentDefinition",
		Subject:   audit.Subject{Kind: "AgentDefinition", Namespace: "wp-sbx-0192", Name: "run-def"},
		Username:  "alice",
		Object:    sandboxDefinitionObject(digest, provider, model),
	}
}

// TestSandboxDefinitionAllowMintsSandboxDocument pins the §5.10 data
// path: a sandbox-class definition allow compiles the run's document into
// the sandbox partition, keyed by the definition digest, with the class
// stamp and the constraint set on the distribution row.
func TestSandboxDefinitionAllowMintsSandboxDocument(t *testing.T) {
	g, store, _, _ := testGate(t)
	g.Engine = allowDefinitionsEngine(t)
	g.Namespaces = &StubNamespaces{Class: true}
	docs := runtimepolicy.NewMap()
	g.PolicyDocs = docs

	v, err := g.run(context.Background(), sandboxDefinitionEval(sandboxDigest, "Gateway", "claude-sonnet-4-5"))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow {
		t.Fatalf("want the sandbox allow, got %s (%s)", v.Decision, v.Reason)
	}
	var doc []byte
	if !awaitCond(func() bool {
		d, err := docs.Get(context.Background(), sandboxDigest)
		if err == nil {
			doc = d
			return true
		}
		return false
	}) {
		t.Fatal("the definition digest was not served after the sandbox allow")
	}
	var parsed map[string]any
	if err := json.Unmarshal(doc, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["releaseDigest"] != sandboxDigest {
		t.Errorf("releaseDigest %v want the definition digest", parsed["releaseDigest"])
	}
	if routing := parsed["routing"].(map[string]any); routing["primary"].(map[string]any)["model"] != "claude-sonnet-4-5" {
		t.Errorf("routing %v want the definition's modelProfile", parsed["routing"])
	}
	if allow := parsed["constraints"].(map[string]any)["modelAllowlist"].([]any); len(allow) != 1 || allow[0] != "claude-sonnet-4-5" {
		t.Errorf("modelAllowlist %v", parsed["constraints"])
	}

	var row *audit.Decision
	if !awaitCond(func() bool {
		for _, r := range mustTail(t, store, 10) {
			if r.EvalPoint == audit.EvalRuntimeDistribution && r.SubjectKind == "AgentDefinition" {
				row = r
				return true
			}
		}
		return false
	}) {
		t.Fatal("no sandbox runtime-distribution row after the compile")
	}
	if row.Decision != audit.DecisionAllow || row.Reason != audit.ReasonPolicyCompiled {
		t.Errorf("row = %s/%s", row.Decision, row.Reason)
	}
	if row.ArtifactDigest != sandboxDigest {
		t.Errorf("row artifact digest %q want the definition digest", row.ArtifactDigest)
	}
	if row.RequestID != v.DecisionID {
		t.Errorf("requestId %q want the source decision id %q", row.RequestID, v.DecisionID)
	}
	var evidence map[string]any
	if err := json.Unmarshal(row.Evidence, &evidence); err != nil {
		t.Fatal(err)
	}
	if evidence["namespaceClass"] != "sandbox" {
		t.Errorf("evidence %v want the class stamp", evidence)
	}
	if allow := evidence["modelAllowlist"].([]any); len(allow) != 1 || allow[0] != "claude-sonnet-4-5" {
		t.Errorf("evidence allowlist %v want the compiled constraint set", evidence["modelAllowlist"])
	}
	if evidence["provider"] != "Gateway" {
		t.Errorf("evidence provider %v", evidence["provider"])
	}
	if dg, ok := evidence["documentDigest"].(string); !ok || dg != runtimepolicy.DocumentDigest(doc) {
		t.Errorf("documentDigest %v want %s", evidence["documentDigest"], runtimepolicy.DocumentDigest(doc))
	}
	if err := store.Verify(); err != nil {
		t.Fatalf("chain after the sandbox compile row: %v", err)
	}
}

// TestSandboxDefinitionDocNeverShadowsProduction is the §5.10 safety pin:
// a production subject's served policy is NEVER a sandbox-stamped document,
// even on an exact digest collision — the production allow claims the pin
// unimpeded (the sandbox compile never touched the ledger) and its
// deny-all document takes the key.
func TestSandboxDefinitionDocNeverShadowsProduction(t *testing.T) {
	g, _, _, _ := testGate(t)
	releaseEngine := g.Engine
	g.Engine = allowDefinitionsEngine(t)
	ns := &StubNamespaces{Class: true}
	g.Namespaces = ns
	docs := runtimepolicy.NewMap()
	g.PolicyDocs = docs

	v, err := g.run(context.Background(), sandboxDefinitionEval(testDigest, "Gateway", "claude-sonnet-4-5"))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow {
		t.Fatalf("want the sandbox allow, got %s (%s): %s", v.Decision, v.Reason, v.Message)
	}
	if !awaitCond(func() bool {
		_, err := docs.Get(context.Background(), testDigest)
		return err == nil
	}) {
		t.Fatal("the sandbox doc must serve before the production allow")
	}

	// The same digest, now a production release allow: the claim must go
	// through and the served document must flip to the production one.
	ns.Class = false
	g.Engine = releaseEngine
	v, err = g.run(context.Background(), &Evaluation{
		EvalPoint:  audit.EvalDeployAdmission,
		Kind:       "AgentRelease",
		Subject:    audit.Subject{Kind: "AgentRelease", Namespace: "ai-agents", Name: "hello-sre"},
		Username:   "alice",
		Repo:       testRepo,
		Digest:     testDigest,
		SpecDigest: testDigest,
		Object:     json.RawMessage(`{"metadata":{"annotations":{"weftplane.io/digest":"` + testDigest + `"}}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow {
		t.Fatalf("want the production allow (no collision), got %s (%s): %s", v.Decision, v.Reason, v.Message)
	}
	var doc []byte
	if !awaitCond(func() bool {
		d, err := docs.Get(context.Background(), testDigest)
		if err != nil {
			return false
		}
		var parsed map[string]any
		if json.Unmarshal(d, &parsed) != nil {
			return false
		}
		constraints, _ := parsed["constraints"].(map[string]any)
		allow, _ := constraints["modelAllowlist"].([]any)
		return len(allow) == 0 // the production deny-all shape
	}) {
		t.Fatal("the production document never took the key from the sandbox doc")
	}
	doc, _ = docs.Get(context.Background(), testDigest)
	if string(doc) == string(sandboxInputBytes()) {
		t.Fatal("the served document must not be the sandbox-stamped doc")
	}
}

func sandboxInputBytes() []byte {
	b, _ := runtimepolicy.CompileSandbox(runtimepolicy.SandboxInput{
		Namespace: "wp-sbx-0192", Name: "run-def", Digest: testDigest,
		Provider: "Gateway", Model: "claude-sonnet-4-5",
		PolicySetHash: "sha256:aa", DecisionID: "0192x",
	})
	return b
}

// TestSandboxDefinitionWithoutCarrierMintsNothing: an unserviceable
// sandbox definition (no digest carrier, or no model profile) allows as
// admission always did — the digest simply stays unserved (fail-closed)
// and no row is written. Admission policy is never changed by the hook.
func TestSandboxDefinitionWithoutCarrierMintsNothing(t *testing.T) {
	for name, ev := range map[string]*Evaluation{
		"no digest annotation": sandboxDefinitionEval("", "Gateway", "claude-sonnet-4-5"),
		"no model profile":     sandboxDefinitionEval(sandboxDigest, "", ""),
	} {
		t.Run(name, func(t *testing.T) {
			g, store, _, _ := testGate(t)
			g.Engine = allowDefinitionsEngine(t)
			g.Namespaces = &StubNamespaces{Class: true}
			docs := runtimepolicy.NewMap()
			g.PolicyDocs = docs
			v, err := g.run(context.Background(), ev)
			if err != nil {
				t.Fatal(err)
			}
			if v.Decision != audit.DecisionAllow {
				t.Fatalf("admission is unchanged, got %s (%s)", v.Decision, v.Reason)
			}
			time.Sleep(50 * time.Millisecond)
			if _, err := docs.Get(context.Background(), sandboxDigest); !errors.Is(err, runtimepolicy.ErrNotFound) {
				t.Fatal("an unserviceable sandbox definition must not mint a document")
			}
			for _, r := range mustTail(t, store, 10) {
				if r.EvalPoint == audit.EvalRuntimeDistribution {
					t.Fatal("no distribution row for an unserviceable sandbox definition")
				}
			}
		})
	}
}

// TestNonSandboxDefinitionStillWritesNothing: the hook is gated on the
// OQ-studio-10 class resolution — a definition allow outside the sandbox
// context compiles nothing (the F-1 surface is untouched for it).
func TestNonSandboxDefinitionStillWritesNothing(t *testing.T) {
	g, store, _, _ := testGate(t)
	g.Engine = allowDefinitionsEngine(t)
	g.Namespaces = &StubNamespaces{Class: false}
	docs := runtimepolicy.NewMap()
	g.PolicyDocs = docs
	v, err := g.run(context.Background(), sandboxDefinitionEval(sandboxDigest, "Gateway", "claude-sonnet-4-5"))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow {
		t.Fatalf("want the allow, got %s (%s)", v.Decision, v.Reason)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := docs.Get(context.Background(), sandboxDigest); !errors.Is(err, runtimepolicy.ErrNotFound) {
		t.Fatal("a non-sandbox definition allow must not mint a sandbox document")
	}
	for _, r := range mustTail(t, store, 10) {
		if r.EvalPoint == audit.EvalRuntimeDistribution {
			t.Fatal("no distribution row outside the sandbox context")
		}
	}
}
