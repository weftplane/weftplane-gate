package admission

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/policy"
	"github.com/weftplane/weftplane-gate/internal/verify"
)

const (
	testDigest = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	testRepo   = "ghcr.io/acme/hello-sre"
	testNow    = "2026-11-18T12:00:00Z"
)

// stubVerifier returns configured results per digest (the enforcement-path
// seam; crypto paths are proven by internal/verify's own suite).
type stubVerifier struct {
	res map[string]verify.Result
}

// mustTail wraps the memory chain's Tail for tests (it cannot fail).
func mustTail(t *testing.T, s *audit.Store, n int) []*audit.Decision {
	t.Helper()
	rows, err := s.Tail(n)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func (s *stubVerifier) VerifyDigest(_ context.Context, _, digest string) (verify.Result, error) {
	if r, ok := s.res[digest]; ok {
		return r, nil
	}
	return verify.Result{Status: verify.StatusUnsigned, CheckedAt: testNow}, nil
}

// failingWriter forces audit-write failures (fail-closed-audit path).
type failingWriter struct{ err error }

func (f *failingWriter) Append(*audit.Decision) error { return f.err }

// failingIdentity forces the fail-closed-inputs path (identity unavailable).
type failingIdentity struct{ err error }

func (f failingIdentity) Resolve(context.Context, string) (policy.Identity, error) {
	return policy.Identity{}, f.err
}

func testGate(t *testing.T) (*Gate, *audit.Store, *stubVerifier, *StubRecords) {
	t.Helper()
	engine, err := policy.NewEngine([]policy.Pack{{
		Name: "platform-baseline",
		Rules: []policy.Rule{
			{ID: "gate.deploy.default-allow", Expression: "wp.publishCommitted() && wp.deployVisible()", Action: policy.ActionAllow, Severity: "info"},
			{ID: "gate.signing.require-cosign", Expression: "!wp.signatureVerified()", Action: policy.ActionDeny, Severity: "critical"},
		},
		Mode: policy.ModeHard,
	}})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	store := audit.NewStore()
	records := NewStubRecords(map[string]policy.Artifact{
		"acme|" + testRepo + "|" + testDigest: {
			Digest: testDigest, Workspace: "acme", PublishState: "committed",
			VisibleForDeploy: true, StaleSeconds: 4, CosignStatus: "verified",
			Scan: policy.Scan{Critical: 0, High: 2, ScannedAt: "2026-11-18T10:00:00Z"},
		},
	})
	g := &Gate{
		Engine: engine,
		Identity: NewStubIdentity(map[string]policy.Identity{
			"alice": {Principal: "0192principal", Workspace: "acme", Mapped: true},
		}),
		Records:  records,
		Quotas:   &StubQuota{Quota: policy.Quota{Kind: "releases", Max: 10, Used: 1, StaleSeconds: 5}},
		Verifier: &stubVerifier{res: map[string]verify.Result{testDigest: {Status: verify.StatusVerified, CheckedAt: testNow}}},
		Writer:   store,
		GateSA:   "system:serviceaccount:weftplane-system:weftplane-gate",
	}
	nowFn := func() time.Time { t, _ := time.Parse(time.RFC3339, testNow); return t }
	g.Now = nowFn
	return g, store, g.Verifier.(*stubVerifier), records
}

// admissionBody builds a create-review for an AgentRelease pinning the digest.
func admissionBody(username string) []byte {
	return admissionBodyOp(username, "CREATE")
}

// admissionUpdateBody is the UPDATE-review shape the condition writer's
// status PUTs produce (the only operation the self-write short-circuit
// honors — gate never creates CRs).
func admissionUpdateBody(username string) []byte {
	return admissionBodyOp(username, "UPDATE")
}

// admissionBodyWithPin builds the same review carrying the given pin
// annotation key.
func admissionBodyWithPin(username, pinKey string) []byte {
	return admissionBodyWithPinOp(username, pinKey, "CREATE")
}

// admissionBodyDryRun is admissionBody with request.dryRun=true — the
// kubectl --dry-run=server / apiserver-side dry-run shape the VWC's
// sideEffects: NoneOnDryRun declaration promises the handler will serve
// without writing.
func admissionBodyDryRun(username string) []byte {
	var req map[string]any
	if err := json.Unmarshal(admissionBody(username), &req); err != nil {
		panic(err)
	}
	req["request"].(map[string]any)["dryRun"] = true
	body, _ := json.Marshal(req)
	return body
}

// admissionBodyOp is admissionBody with an explicit operation — the
// self-write short-circuit's UPDATE-only narrowing (G-2) is pinned
// against the forged-CREATE shape.
func admissionBodyOp(username, operation string) []byte {
	return admissionBodyWithPinOp(username, "weftplane.io/digest", operation)
}

func admissionBodyWithPinOp(username, pinKey, operation string) []byte {
	obj := map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{pinKey: testDigest}},
		"spec":     map[string]any{"artifact": map[string]any{"digest": testDigest, "repository": testRepo}},
	}
	raw, _ := json.Marshal(obj)
	req := map[string]any{
		"apiVersion": "admission.k8s.io/v1",
		"kind":       "AdmissionReview",
		"request": map[string]any{
			"uid":       "req-1",
			"operation": operation,
			"kind":      map[string]any{"group": "agents.weftplane.io", "version": "v1alpha1", "kind": "AgentRelease"},
			"name":      "sre-assistant-prod",
			"namespace": "ai-agents",
			"userInfo":  map[string]any{"username": username},
			"object":    json.RawMessage(raw),
		},
	}
	body, _ := json.Marshal(req)
	return body
}

// admissionDefinitionBody builds a create-review for an AgentDefinition
// whose instructions carry an artifactRef — the frozen CRD's only spec
// digest slot. pin is the annotation value.
func admissionDefinitionBody(username, pin string) []byte {
	obj := map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{"annotations.weftplane.io/digest": pin}},
		"spec": map[string]any{"instructions": map[string]any{
			"artifactRef": map[string]any{"repository": testRepo, "digest": testDigest},
		}},
	}
	raw, _ := json.Marshal(obj)
	req := map[string]any{
		"apiVersion": "admission.k8s.io/v1",
		"kind":       "AdmissionReview",
		"request": map[string]any{
			"uid":       "req-def-1",
			"operation": "CREATE",
			"kind":      map[string]any{"group": "agents.weftplane.io", "version": "v1alpha1", "kind": "AgentDefinition"},
			"name":      "sre-def",
			"namespace": "ai-agents",
			"userInfo":  map[string]any{"username": username},
			"object":    json.RawMessage(raw),
		},
	}
	body, _ := json.Marshal(req)
	return body
}

// admissionMCPBody builds a create-review for an image-sourced MCPArtifact
// pinning the canonical key.
func admissionMCPBody(username string) []byte {
	obj := map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{"annotations.weftplane.io/digest": testDigest}},
		"spec": map[string]any{"source": map[string]any{"image": map[string]any{
			"repository": testRepo, "digest": testDigest,
		}}},
	}
	raw, _ := json.Marshal(obj)
	req := map[string]any{
		"apiVersion": "admission.k8s.io/v1",
		"kind":       "AdmissionReview",
		"request": map[string]any{
			"uid":       "req-mcp-1",
			"operation": "CREATE",
			"kind":      map[string]any{"group": "agents.weftplane.io", "version": "v1alpha1", "kind": "MCPArtifact"},
			"name":      "web-fetch",
			"namespace": "ai-agents",
			"userInfo":  map[string]any{"username": username},
			"object":    json.RawMessage(raw),
		},
	}
	body, _ := json.Marshal(req)
	return body
}

// admissionInlineDefinitionBody builds a create-review for a pinless-
// inline AgentDefinition (the bring-up fixture shape); pin "" omits the
// annotation entirely.
func admissionInlineDefinitionBody(username, pin string) []byte {
	meta := map[string]any{}
	if pin != "" {
		meta["annotations"] = map[string]any{"annotations.weftplane.io/digest": pin}
	}
	obj := map[string]any{
		"metadata": meta,
		"spec":     map[string]any{"instructions": map[string]any{"inline": "You are a demo agent."}},
	}
	raw, _ := json.Marshal(obj)
	req := map[string]any{
		"apiVersion": "admission.k8s.io/v1",
		"kind":       "AdmissionReview",
		"request": map[string]any{
			"uid":       "req-def-inline-1",
			"operation": "CREATE",
			"kind":      map[string]any{"group": "agents.weftplane.io", "version": "v1alpha1", "kind": "AgentDefinition"},
			"name":      "sre-def-inline",
			"namespace": "ai-agents",
			"userInfo":  map[string]any{"username": username},
			"object":    json.RawMessage(raw),
		},
	}
	body, _ := json.Marshal(req)
	return body
}

// admissionRemoteMCPArtifactBody builds a create-review for a digestless
// remote MCPArtifact (the operator's C2a annotation-only convention); pin
// "" omits the annotation entirely.
func admissionRemoteMCPArtifactBody(username, pin string) []byte {
	meta := map[string]any{}
	if pin != "" {
		meta["annotations"] = map[string]any{"annotations.weftplane.io/digest": pin}
	}
	obj := map[string]any{
		"metadata": meta,
		"spec": map[string]any{
			"source":    map[string]any{"remote": map[string]any{"url": "https://mcp.example.com/sse"}},
			"transport": "sse",
		},
	}
	raw, _ := json.Marshal(obj)
	req := map[string]any{
		"apiVersion": "admission.k8s.io/v1",
		"kind":       "AdmissionReview",
		"request": map[string]any{
			"uid":       "req-mcp-remote-1",
			"operation": "CREATE",
			"kind":      map[string]any{"group": "agents.weftplane.io", "version": "v1alpha1", "kind": "MCPArtifact"},
			"name":      "demo-mcp",
			"namespace": "ai-agents",
			"userInfo":  map[string]any{"username": username},
			"object":    json.RawMessage(raw),
		},
	}
	body, _ := json.Marshal(req)
	return body
}

func postAdmission(t *testing.T, g *Gate, body []byte) admissionEnvelope {
	t.Helper()
	srv := httptest.NewServer(Handler(g))
	t.Cleanup(srv.Close)
	resp, err := http.Post(srv.URL+"/admission", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var env admissionEnvelope
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	return env
}

func TestAdmissionUnsignedDeployDeniedWithDecisionRecord(t *testing.T) {
	// The S3-demo shape: unsigned artifact deploy blocked by Gate with a
	// decision record in the hash chain.
	g, store, sv, _ := testGate(t)
	sv.res[testDigest] = verify.Result{Status: verify.StatusUnsigned, CheckedAt: testNow}
	env := postAdmission(t, g, admissionBody("alice"))
	if env.Response == nil || env.Response.Allowed {
		t.Fatalf("want deny, got %+v", env)
	}
	if env.Response.Status == nil || env.Response.Status.Code != 422 {
		t.Fatalf("status = %+v, want 422", env.Response.Status)
	}
	if !strings.Contains(env.Response.Status.Message, "gate.signing.require-cosign") {
		t.Errorf("message = %q, want the denying rule named", env.Response.Status.Message)
	}
	// Decision record: chain verifies, row names the rule.
	if err := store.Verify(); err != nil {
		t.Fatalf("chain: %v", err)
	}
	tail := mustTail(t, store, 10)
	if len(tail) != 1 {
		t.Fatalf("rows = %d, want 1", len(tail))
	}
	d := tail[0]
	if d.Decision != audit.DecisionDeny || d.EvalPoint != audit.EvalDeployAdmission || d.Advisory {
		t.Errorf("row = %s/%s advisory=%v", d.Decision, d.EvalPoint, d.Advisory)
	}
	if !containsStr(d.RuleIDs, "gate.signing.require-cosign") {
		t.Errorf("ruleIDs = %v", d.RuleIDs)
	}
	if d.Reason != audit.ReasonPolicyDeny || d.SubjectName != "sre-assistant-prod" || d.ArtifactDigest != testDigest {
		t.Errorf("row meta: %+v", d)
	}
	if d.ID == "" {
		t.Error("decision id unassigned")
	}
	var evidence map[string]any
	if err := json.Unmarshal(d.Evidence, &evidence); err != nil {
		t.Fatalf("evidence: %v", err)
	}
	if evidence["publishState"] != "committed" {
		t.Errorf("evidence = %v", evidence)
	}
}

func TestAdmissionSignedCommittedAllows(t *testing.T) {
	g, store, _, _ := testGate(t)
	env := postAdmission(t, g, admissionBody("alice"))
	if env.Response == nil || !env.Response.Allowed {
		t.Fatalf("want allow, got %+v", env)
	}
	if env.Response.Status != nil {
		t.Errorf("allow carries no status: %+v", env.Response.Status)
	}
	if err := store.Verify(); err != nil {
		t.Fatal(err)
	}
	if len(mustTail(t, store, 10)) != 1 || mustTail(t, store, 1)[0].Decision != audit.DecisionAllow {
		t.Fatal("allow not recorded")
	}
}

// A dry-run admission is still evaluated — the deny verdict and its rules
// come back exactly as for a real write — but Gate must not record a
// decision row: the VWC declares sideEffects: NoneOnDryRun.
func TestAdmissionDryRunDenySkipsDecisionRecord(t *testing.T) {
	g, store, sv, _ := testGate(t)
	sv.res[testDigest] = verify.Result{Status: verify.StatusUnsigned, CheckedAt: testNow}
	env := postAdmission(t, g, admissionBodyDryRun("alice"))
	if env.Response == nil || env.Response.Allowed {
		t.Fatalf("dry-run deny verdict must still deny, got %+v", env)
	}
	if env.Response.Status == nil || env.Response.Status.Code != 422 ||
		!strings.Contains(env.Response.Status.Message, "gate.signing.require-cosign") {
		t.Fatalf("status = %+v, want 422 naming the denying rule", env.Response.Status)
	}
	if err := store.Verify(); err != nil {
		t.Fatalf("chain: %v", err)
	}
	if tail := mustTail(t, store, 10); len(tail) != 0 {
		t.Fatalf("dry-run must write no decision row, got %d", len(tail))
	}
}

func TestAdmissionDryRunAllowSkipsRecord(t *testing.T) {
	g, store, _, _ := testGate(t)
	env := postAdmission(t, g, admissionBodyDryRun("alice"))
	if env.Response == nil || !env.Response.Allowed {
		t.Fatalf("dry-run allow verdict must still allow, got %+v", env)
	}
	if tail := mustTail(t, store, 10); len(tail) != 0 {
		t.Fatalf("dry-run must write no decision row, got %d", len(tail))
	}
}

// Fail-closed input paths skip their write-ahead rows on dry-run too — the
// deny verdict and its cause still come back.
func TestAdmissionDryRunInputsUnavailableSkipsRecord(t *testing.T) {
	g, store, _, _ := testGate(t)
	g.Identity = failingIdentity{err: errors.New("core unavailable")}
	ev := bindEval(nil)
	ev.DryRun = true
	v, err := g.Admit(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionDeny || v.Reason != audit.ReasonFailClosedInputs {
		t.Fatalf("want fail-closed-inputs deny, got %+v", v)
	}
	if !strings.Contains(v.Message, "identity mapping") {
		t.Fatalf("message = %q, want the unavailable input named", v.Message)
	}
	if tail := mustTail(t, store, 10); len(tail) != 0 {
		t.Fatalf("dry-run must write no decision row, got %d", len(tail))
	}
}

// A dry-run require-approval verdict allows the dry run (park posture is
// unchanged) but binds no approval and mints no decision id — the real
// write re-admits with dryRun=false and binds then.
func TestAdmissionDryRunRequireApprovalSkipsBinding(t *testing.T) {
	g, store, svc := approvalBindingGate(t)
	ev := bindEval(nil)
	ev.DryRun = true
	v, err := g.Admit(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionRequireApproval {
		t.Fatalf("dry-run require-approval verdict must be evaluated, got %+v", v)
	}
	if v.DecisionID != "" {
		t.Fatalf("dry-run must mint no decision id, got %q", v.DecisionID)
	}
	if list, _ := svc.Store.List(); len(list) != 0 {
		t.Fatalf("dry-run must bind no approval, got %d", len(list))
	}
	if tail := mustTail(t, store, 10); len(tail) != 0 {
		t.Fatalf("dry-run must write no decision row, got %d", len(tail))
	}
}

func TestAdmissionPolicyPendingDenied(t *testing.T) {
	g, _, _, records := testGate(t)
	records.mu.Lock()
	rec := records.byKey["acme|"+testRepo+"|"+testDigest]
	rec.PublishState = "policy-pending"
	records.byKey["acme|"+testRepo+"|"+testDigest] = rec
	records.mu.Unlock()

	env := postAdmission(t, g, admissionBody("alice"))
	if env.Response == nil || env.Response.Allowed {
		t.Fatal("want deny")
	}
	if !strings.Contains(env.Response.Status.Message, "policy-pending") ||
		!strings.Contains(env.Response.Status.Message, policy.RulePublishCommitted) {
		t.Errorf("message = %q", env.Response.Status.Message)
	}
}

func TestAdmissionReferralUnsignedDenied(t *testing.T) {
	g, _, _, records := testGate(t)
	refDigest := "sha256:fedcbafedcbafedcbafedcbafedcbafedcbafedcbafedcbafedcbafedcbafedcba"
	records.mu.Lock()
	rec := records.byKey["acme|"+testRepo+"|"+testDigest]
	rec.Referrals = []policy.Referral{{Kind: "skill", Name: "triage", ResolvedDigest: refDigest, Repo: "ghcr.io/acme/triage"}}
	records.byKey["acme|"+testRepo+"|"+testDigest] = rec
	records.mu.Unlock()

	env := postAdmission(t, g, admissionBody("alice"))
	if env.Response == nil || env.Response.Allowed {
		t.Fatal("want deny")
	}
	if !strings.Contains(env.Response.Status.Message, policy.RuleReferralsVerified) {
		t.Errorf("message = %q", env.Response.Status.Message)
	}

	// sha256:external tool referrals are exempt.
	records.mu.Lock()
	rec = records.byKey["acme|"+testRepo+"|"+testDigest]
	rec.Referrals = []policy.Referral{{Kind: "mcp", Name: "web-fetch", ResolvedDigest: "sha256:external"}}
	records.byKey["acme|"+testRepo+"|"+testDigest] = rec
	records.mu.Unlock()
	if env := postAdmission(t, g, admissionBody("alice")); !env.Response.Allowed {
		t.Errorf("external referral: %+v", env.Response)
	}
}

// TestAdmissionSubAgentReferralVerified pins 3b F7: subAgent referrals are
// gate-verified like skill/prompt/mcp (S1 re-check F2) — a real digest
// with a signature present admits; signature absent denies unevaluated via
// the baseline.
func TestAdmissionSubAgentReferralVerified(t *testing.T) {
	g, _, sv, records := testGate(t)
	refDigest := "sha256:fedcbafedcbafedcbafedcbafedcbafedcbafedcbafedcbafedcbafedcbafedcba"
	sv.res[refDigest] = verify.Result{Status: verify.StatusVerified, CheckedAt: testNow}
	records.mu.Lock()
	rec := records.byKey["acme|"+testRepo+"|"+testDigest]
	rec.Referrals = []policy.Referral{{Kind: "subAgent", Name: "planner", ResolvedDigest: refDigest, Repo: "acme/weftplane/agent/planner"}}
	records.byKey["acme|"+testRepo+"|"+testDigest] = rec
	records.mu.Unlock()
	if env := postAdmission(t, g, admissionBody("alice")); !env.Response.Allowed {
		t.Errorf("verified subAgent referral: %+v", env.Response)
	}

	delete(sv.res, refDigest) // stubVerifier answers unsigned
	if env := postAdmission(t, g, admissionBody("alice")); env.Response.Allowed {
		t.Errorf("unsigned subAgent referral must deny: %+v", env.Response)
	} else if !strings.Contains(env.Response.Status.Message, policy.RuleReferralsVerified) {
		t.Errorf("message = %q", env.Response.Status.Message)
	}
}

// TestAdmissionCanonicalPinAdmits pins the platform bring-up fix: a CR
// carrying the canonical "annotations."-prefixed pin (what Core and the
// operator write) admits — the bare key alone was why every core-deployed
// CR denied.
func TestAdmissionCanonicalPinAdmits(t *testing.T) {
	g, _, _, _ := testGate(t)
	env := postAdmission(t, g, admissionBodyWithPin("alice", "annotations.weftplane.io/digest"))
	if env.Response == nil || !env.Response.Allowed {
		t.Fatalf("canonical pin must admit, got %+v", env)
	}
}

// TestAdmissionAgentDefinitionArtifactRefAdmits pins the specDigest fix:
// a definition whose pin matches spec.instructions.artifactRef.digest is a
// legitimate human write and must admit.
func TestAdmissionAgentDefinitionArtifactRefAdmits(t *testing.T) {
	g, _, _, _ := testGate(t)
	env := postAdmission(t, g, admissionDefinitionBody("alice", testDigest))
	if env.Response == nil || !env.Response.Allowed {
		t.Fatalf("artifactRef definition with matching pin must admit, got %+v", env)
	}
}

// TestAdmissionAgentDefinitionGarbagePinDenied: a definition carrying a pin
// that cannot be honored denies on digest-pinned.
func TestAdmissionAgentDefinitionGarbagePinDenied(t *testing.T) {
	g, _, _, _ := testGate(t)
	env := postAdmission(t, g, admissionDefinitionBody("alice", "sha256:deadbeef"))
	if env.Response == nil || env.Response.Allowed {
		t.Fatalf("garbage pin must deny, got %+v", env)
	}
	if !strings.Contains(env.Response.Status.Message, policy.RuleDigestPinned) {
		t.Errorf("message = %q, want %s named", env.Response.Status.Message, policy.RuleDigestPinned)
	}
}

// TestAdmissionMCPImageArtifactAdmits pins the corrected probe path: an
// image-sourced MCPArtifact carries its digest at spec.source.image.digest,
// and its quota ask is the truthful kind dimension (regression: kinds
// without a Core dimension must not deny via an empty quota Kind).
func TestAdmissionMCPImageArtifactAdmits(t *testing.T) {
	g, _, _, _ := testGate(t)
	stub := g.Quotas.(*StubQuota)
	env := postAdmission(t, g, admissionMCPBody("alice"))
	if env.Response == nil || !env.Response.Allowed {
		t.Fatalf("image-sourced MCPArtifact with matching pin must admit, got %+v", env)
	}
	if len(stub.Asked) != 1 || stub.Asked[0] != "MCPArtifact" {
		t.Errorf("quota ask = %v, want the truthful kind dimension", stub.Asked)
	}
}

// allowDefinitionsEngine swaps in the bring-up-style pack: an allow rule
// over definitions, no signature requirement (the prod baseline pack
// shape) — the pack a pinless-inline definition is evaluated under.
func allowDefinitionsEngine(t *testing.T) *policy.Engine {
	t.Helper()
	engine, err := policy.NewEngine([]policy.Pack{{
		Name: "bringup-style",
		Rules: []policy.Rule{{
			ID: "bringup.allow-definitions", Expression: `request.kind == "AgentDefinition"`,
			Action: policy.ActionAllow, Severity: "info",
		}},
		Mode: policy.ModeHard,
	}})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	return engine
}

// TestAdmissionInlineDefinitionAdmits pins the sanctioned exemption: a
// pinless-inline definition (no spec digest, no pin) admits — the T1
// bring-up fixture shape that the digest-pinned baseline denied. The quota
// ask must carry the truthful kind dimension (never ""): the stub models
// Core's CodeNotFound-for-unknown-kind seam, so the admission exercises
// the unbounded pass end-to-end.
func TestAdmissionInlineDefinitionAdmits(t *testing.T) {
	g, _, _, _ := testGate(t)
	g.Engine = allowDefinitionsEngine(t)
	stub := g.Quotas.(*StubQuota)
	env := postAdmission(t, g, admissionInlineDefinitionBody("alice", ""))
	if env.Response == nil || !env.Response.Allowed {
		t.Fatalf("pinless-inline definition must admit, got %+v", env)
	}
	if len(stub.Asked) != 1 || stub.Asked[0] != "AgentDefinition" {
		t.Errorf("quota ask = %v, want the truthful kind dimension", stub.Asked)
	}
}

// TestAdmissionInlineDefinitionGarbagePinDenied: a present pin on a
// definition still gates — present-but-mismatched denies, fail-closed.
func TestAdmissionInlineDefinitionGarbagePinDenied(t *testing.T) {
	g, _, _, _ := testGate(t)
	g.Engine = allowDefinitionsEngine(t)
	env := postAdmission(t, g, admissionInlineDefinitionBody("alice", "sha256:deadbeef"))
	if env.Response == nil || env.Response.Allowed {
		t.Fatalf("definition with a present garbage pin must deny, got %+v", env)
	}
	if !strings.Contains(env.Response.Status.Message, policy.RuleDigestPinned) {
		t.Errorf("message = %q, want %s named", env.Response.Status.Message, policy.RuleDigestPinned)
	}
}

// TestAdmissionInlineDefinitionPackStillGates: the exemption skips only
// the baseline's digest and registry-view checks — policy packs still
// evaluate against digestless definitions.
func TestAdmissionInlineDefinitionPackStillGates(t *testing.T) {
	g, _, _, _ := testGate(t) // default engine denies !signatureVerified
	env := postAdmission(t, g, admissionInlineDefinitionBody("alice", ""))
	if env.Response == nil || env.Response.Allowed {
		t.Fatalf("pack rules must still gate digestless definitions, got %+v", env)
	}
	if !strings.Contains(env.Response.Status.Message, "gate.signing.require-cosign") {
		t.Errorf("message = %q, want the pack rule named", env.Response.Status.Message)
	}
}

// allowMCPArtifactsEngine mirrors allowDefinitionsEngine for the
// remote/stdio MCPArtifact exemption: an allow rule over MCPArtifacts, no
// signature requirement.
func allowMCPArtifactsEngine(t *testing.T) *policy.Engine {
	t.Helper()
	engine, err := policy.NewEngine([]policy.Pack{{
		Name: "bringup-style",
		Rules: []policy.Rule{{
			ID: "bringup.allow-mcpartifacts", Expression: `request.kind == "MCPArtifact"`,
			Action: policy.ActionAllow, Severity: "info",
		}},
		Mode: policy.ModeHard,
	}})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	return engine
}

// TestAdmissionRemoteMCPArtifactAdmits pins the S3-1 unblocker end to
// end: a pinless remote MCPArtifact (no spec digest — image sources are
// CRD-required to carry one) admits, proving the C2 record fetch is
// skipped — with the fetch running, the empty key denies fail-closed.
// The quota ask must carry the truthful kind dimension.
func TestAdmissionRemoteMCPArtifactAdmits(t *testing.T) {
	g, store, _, _ := testGate(t)
	g.Engine = allowMCPArtifactsEngine(t)
	stub := g.Quotas.(*StubQuota)
	env := postAdmission(t, g, admissionRemoteMCPArtifactBody("alice", ""))
	if env.Response == nil || !env.Response.Allowed {
		t.Fatalf("pinless remote MCPArtifact must admit, got %+v", env)
	}
	if len(stub.Asked) != 1 || stub.Asked[0] != "MCPArtifact" {
		t.Errorf("quota ask = %v, want the truthful kind dimension", stub.Asked)
	}
	// No verification ran (nothing to verify) — the decision row carries
	// no cosign evidence rather than a bogus error/empty status.
	if err := store.Verify(); err != nil {
		t.Fatalf("chain: %v", err)
	}
	var evidence map[string]any
	if err := json.Unmarshal(mustTail(t, store, 1)[0].Evidence, &evidence); err != nil {
		t.Fatalf("evidence: %v", err)
	}
	if _, ok := evidence["cosign"]; ok {
		t.Errorf("digestless MCPArtifact must not carry a cosign evidence row: %v", evidence)
	}
}

// TestAdmissionRemoteMCPArtifactPinDenied: a present pin on a remote
// MCPArtifact still gates — fail-closed to the pin.
func TestAdmissionRemoteMCPArtifactPinDenied(t *testing.T) {
	g, _, _, _ := testGate(t)
	g.Engine = allowMCPArtifactsEngine(t)
	env := postAdmission(t, g, admissionRemoteMCPArtifactBody("alice", "sha256:deadbeef"))
	if env.Response == nil || env.Response.Allowed {
		t.Fatalf("remote MCPArtifact with a present pin must deny, got %+v", env)
	}
	if !strings.Contains(env.Response.Status.Message, policy.RuleDigestPinned) {
		t.Errorf("message = %q, want %s named", env.Response.Status.Message, policy.RuleDigestPinned)
	}
}

func TestAdmissionFailClosedInputs(t *testing.T) {
	g, _, _, records := testGate(t)
	records.FailWith(errors.New("registry c2 unreachable"))
	env := postAdmission(t, g, admissionBody("alice"))
	if env.Response == nil || env.Response.Allowed {
		t.Fatal("want deny")
	}
	if !strings.Contains(env.Response.Status.Message, "registry artifact record unavailable") {
		t.Errorf("message = %q", env.Response.Status.Message)
	}
	if err := g.Writer.(*audit.Store).Verify(); err != nil {
		t.Fatal(err)
	}
	if row := mustTail(t, g.Writer.(*audit.Store), 1)[0]; row.Reason != audit.ReasonFailClosedInputs {
		t.Errorf("reason = %q", row.Reason)
	}
}

func TestAdmissionFailClosedAudit(t *testing.T) {
	g, _, _, _ := testGate(t)
	g.Writer = &failingWriter{err: errors.New("db down")}
	env := postAdmission(t, g, admissionBody("alice"))
	if env.Response == nil || env.Response.Allowed {
		t.Fatal("want deny")
	}
	if !strings.Contains(env.Response.Status.Message, "fail-closed") {
		t.Errorf("message = %q", env.Response.Status.Message)
	}
}

func TestAdmissionSelfWriteShortCircuit(t *testing.T) {
	g, store, _, _ := testGate(t)
	// The real shape: the writer's status PUT arrives as UPDATE.
	env := postAdmission(t, g, admissionUpdateBody("system:serviceaccount:weftplane-system:weftplane-gate"))
	if env.Response == nil || !env.Response.Allowed {
		t.Fatal("want allow for gate's own SA")
	}
	if len(mustTail(t, store, 10)) != 0 {
		t.Errorf("self-write recorded a row; want none")
	}
	// G-2: the username is body-supplied (the review is cert-less), so a
	// CREATE claiming the gate SA must NOT short-circuit — it evaluates
	// and records like any other write. (The condition writer only ever
	// UPDATEs; CREATE can never be a self-write.)
	env = postAdmission(t, g, admissionBody("system:serviceaccount:weftplane-system:weftplane-gate"))
	if env.Response == nil || env.Response.Allowed {
		t.Fatal("forged CREATE must not ride the self-write short-circuit")
	}
	if len(mustTail(t, store, 10)) != 1 {
		t.Errorf("forged CREATE must record its decision row; got %d", len(mustTail(t, store, 10)))
	}
}

// hangingVerifier blocks until its context dies — the G-5 probe: a
// verifier that ignores its deadline must not stall admission past the
// per-input budget (a slow registry must not become a deploy outage under
// failurePolicy: Fail).
type hangingVerifier struct{}

func (hangingVerifier) VerifyDigest(ctx context.Context, _, _ string) (verify.Result, error) {
	<-ctx.Done()
	return verify.Result{}, ctx.Err()
}

// TestVerifyDigestWithinInputBudget pins G-5: VerifyDigest rides the same
// §6.2 per-input budget as records/quota/identity. Under a verifier that
// never returns on its own, Admit must still complete (deny — the expired
// verification is an error result the signing rules deny unevaluated)
// within the budget.
func TestVerifyDigestWithinInputBudget(t *testing.T) {
	g, store, _, _ := testGate(t)
	g.Verifier = hangingVerifier{}
	done := make(chan *Verdict, 1)
	go func() {
		v, err := g.Admit(context.Background(), bindEval(nil))
		if err != nil {
			t.Error(err)
			return
		}
		done <- v
	}()
	select {
	case v := <-done:
		if v.Decision != audit.DecisionDeny {
			t.Fatalf("budget-expired verify must deny, got %s", v.Decision)
		}
		if len(mustTail(t, store, 10)) != 1 {
			t.Fatal("the deny must be recorded")
		}
	case <-time.After(inputBudget + 2*time.Second):
		t.Fatal("verify ran past the input budget")
	}
}

// TestEvalActorBindsToPeer pins the G-1 eval-side binding: a verified
// peer with no actor header binds the username itself (the body username
// is advisory), and a header naming a different principal than the peer
// refuses — identity/quota inputs resolve under the peer, never an
// asserted name.
func TestEvalActorBindsToPeer(t *testing.T) {
	g, store, _, _ := testGate(t)
	srv := httptest.NewServer(withPeer(Handler(g), "alice"))
	t.Cleanup(srv.Close)

	post := func(username, actor string) (*evalResponse, int) {
		t.Helper()
		body, _ := json.Marshal(evalRequest{
			EvalPoint: audit.EvalPublish, Username: username, Kind: "AgentRelease",
			Repo: testRepo, Digest: testDigest, SpecDigest: testDigest,
		})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/eval", bytes.NewReader(body))
		if actor != "" {
			req.Header.Set("X-Weftplane-Actor-Id", actor)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out evalResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return &out, resp.StatusCode
	}

	// Header asserting another principal than the cert → refuse.
	_, code := post("alice", "0192someoneelse")
	if code != http.StatusUnauthorized {
		t.Fatalf("actor/peer mismatch: want 401, got %d", code)
	}
	if n := len(mustTail(t, store, 10)); n != 0 {
		t.Fatalf("refused evals record nothing, got %d rows", n)
	}

	// No header: the peer binds the username — the eval resolves alice's
	// identity (0192principal), not the body's mallory (unmapped).
	_, code = post("mallory", "")
	if code != http.StatusOK {
		t.Fatalf("peer-bound eval: want 200, got %d", code)
	}
	rows := mustTail(t, store, 10)
	if len(rows) != 1 || rows[0].PrincipalID != "0192principal" {
		t.Fatalf("eval must resolve the peer's identity, got %+v", rows)
	}
}

// TestEvalCorePeerForwardsActor pins the Core-proxy exception: the verified
// sa/core peer (CN or SPIFFE URI) authenticates the end user and forwards the
// resolved principal, so a header naming another principal resolves that
// principal's identity. Every other verified peer keeps the strict binding.
func TestEvalCorePeerForwardsActor(t *testing.T) {
	post := func(t *testing.T, peer string) (int, []*audit.Decision) {
		t.Helper()
		g, store, _, _ := testGate(t)
		srv := httptest.NewServer(withPeer(Handler(g), peer))
		t.Cleanup(srv.Close)
		body, _ := json.Marshal(evalRequest{
			EvalPoint: audit.EvalPublish, Username: "ignored-body", Kind: "AgentRelease",
			Repo: testRepo, Digest: testDigest, SpecDigest: testDigest,
		})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/eval", bytes.NewReader(body))
		req.Header.Set("X-Weftplane-Actor-Id", "alice")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, mustTail(t, store, 10)
	}

	for _, peer := range []string{"sa/core", "spiffe://weftplane/ns/weftplane/sa/core"} {
		t.Run(peer, func(t *testing.T) {
			code, rows := post(t, peer)
			if code != http.StatusOK {
				t.Fatalf("Core peer forwarded eval: want 200, got %d", code)
			}
			if len(rows) != 1 || rows[0].PrincipalID != "0192principal" {
				t.Fatalf("eval must resolve the forwarded actor's identity, got %+v", rows)
			}
		})
	}

	code, rows := post(t, "sa/gate")
	if code != http.StatusUnauthorized {
		t.Fatalf("non-Core peer mismatch: want 401, got %d", code)
	}
	if len(rows) != 0 {
		t.Fatalf("refused evals record nothing, got %d rows", len(rows))
	}
}

// TestEvalPublishSkipsAdmissionBaseline pins the §6.2 publish pre-check:
// publish-point packs evaluate against an artifact that does not exist yet,
// so the admission baseline invariants (CR digest pin, Registry publish
// state, deploy visibility, k8s identity mapping) do not block it. The
// default-deny backstop still refuses when no publish rule matches.
func TestEvalPublishSkipsAdmissionBaseline(t *testing.T) {
	const actor = "01a2a41b-6754-7000-91e7-b1b50e6dfdec"
	newGate := func(t *testing.T, rules []policy.Rule) (*Gate, *audit.Store) {
		t.Helper()
		engine, err := policy.NewEngine([]policy.Pack{{Name: "publish-test", Mode: policy.ModeHard, Rules: rules}})
		if err != nil {
			t.Fatal(err)
		}
		store := audit.NewStore()
		return &Gate{
			Engine: engine, Identity: NewStubIdentity(nil), Records: NewStubRecords(nil),
			Quotas: &StubQuota{}, Verifier: &stubVerifier{res: map[string]verify.Result{}},
			Writer: store, GateSA: "system:serviceaccount:weftplane-system:weftplane-gate",
			Now: func() time.Time { tt, _ := time.Parse(time.RFC3339, testNow); return tt },
		}, store
	}
	post := func(t *testing.T, g *Gate) (*evalResponse, int) {
		t.Helper()
		srv := httptest.NewServer(withPeer(Handler(g), "sa/core"))
		t.Cleanup(srv.Close)
		body, _ := json.Marshal(evalRequest{
			EvalPoint: audit.EvalPublish, Username: actor, Kind: "Artifact",
			Name: "e2e-agent", Workspace: "default", SpecDigest: testDigest, Digest: testDigest,
			Object: json.RawMessage(`{"type":"agent","name":"e2e-agent","version":"0.1.0","descriptorDigest":"` + testDigest + `"}`),
		})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/eval", bytes.NewReader(body))
		req.Header.Set("X-Weftplane-Actor-Id", actor)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out evalResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return &out, resp.StatusCode
	}

	t.Run("publish rule allows", func(t *testing.T) {
		g, store := newGate(t, []policy.Rule{{
			ID: "publish.allow.artifacts", Expression: `request.kind == "Artifact"`,
			Action: policy.ActionAllow, Severity: "info",
		}})
		out, code := post(t, g)
		if code != http.StatusOK || out.Decision != audit.DecisionAllow {
			t.Fatalf("publish eval: want 200 allow, got %d %+v", code, out)
		}
		rows := mustTail(t, store, 10)
		if len(rows) != 1 || rows[0].PrincipalID != actor || rows[0].WorkspaceID != "default" {
			t.Fatalf("publish decision row = %+v", rows)
		}
	})

	t.Run("no published rule default-denies", func(t *testing.T) {
		g, _ := newGate(t, nil)
		out, code := post(t, g)
		if code != http.StatusOK || out.Decision != audit.DecisionDeny {
			t.Fatalf("publish eval without rule: want 200 deny, got %d %+v", code, out)
		}
		if len(out.RuleIDs) != 1 || out.RuleIDs[0] != policy.RuleDefaultDeny {
			t.Fatalf("default-deny backstop: got ruleIds %v", out.RuleIDs)
		}
	})
}

// TestEvalPrincipallessLeafRefuses drives the G-1 rider end-to-end: a
// chain that verifies but names no principal (no URI SAN, no CN) passes
// the wrapper ONLY for the cert-less webhook — the eval surface refuses
// the actor header instead of resolving identity/quota under an asserted
// name, and the /admission exemption is unchanged on the same wire.
func TestEvalPrincipallessLeafRefuses(t *testing.T) {
	g, store, _, _ := testGate(t)
	base := RequireVerifiedPeer(Handler(g))
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
		base.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	body, _ := json.Marshal(evalRequest{
		EvalPoint: audit.EvalPublish, Kind: "AgentRelease",
		Repo: testRepo, Digest: testDigest, SpecDigest: testDigest,
	})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/eval", bytes.NewReader(body))
	req.Header.Set("X-Weftplane-Actor-Id", "alice")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("principal-less leaf eval: want 401, got %d", resp.StatusCode)
	}
	if n := len(mustTail(t, store, 10)); n != 0 {
		t.Fatalf("refused evals record nothing, got %d rows", n)
	}

	// The same wire reaches /admission — the cert-less exemption is intact.
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/admission", bytes.NewReader(admissionBody("alice")))
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/admission with a principal-less leaf must stay reachable: %d", resp.StatusCode)
	}
}

func TestEvalAPIAdvisory(t *testing.T) {
	g, store, sv, _ := testGate(t)
	sv.res[testDigest] = verify.Result{Status: verify.StatusUnsigned, CheckedAt: testNow}
	srv := httptest.NewServer(Handler(g))
	t.Cleanup(srv.Close)

	body, _ := json.Marshal(evalRequest{
		EvalPoint: audit.EvalPublish, RequestID: "core-req-1", Username: "alice",
		Kind: "AgentRelease", Workspace: "acme", Repo: testRepo, Digest: testDigest,
		SpecDigest: testDigest,
		Object:     json.RawMessage(`{"metadata":{"annotations":{"weftplane.io/digest":"` + testDigest + `"}}}`),
	})
	resp, err := http.Post(srv.URL+"/v1/eval", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out evalResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.Decision != audit.DecisionDeny {
		t.Errorf("decision = %s (unsigned => signing deny), ruleIds %v", out.Decision, out.RuleIDs)
	}
	if out.DecisionID == "" {
		t.Error("decisionId missing")
	}
	rows := mustTail(t, store, 10)
	if len(rows) != 1 || !rows[0].Advisory || rows[0].EvalPoint != audit.EvalPublish {
		t.Fatalf("rows: %+v", rows)
	}

	// Unknown eval points are rejected.
	bad, _ := json.Marshal(evalRequest{EvalPoint: audit.EvalDeployAdmission})
	resp2, err := http.Post(srv.URL+"/v1/eval", "application/json", bytes.NewReader(bad))
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Errorf("binding eval point over eval API: %d, want 400", resp2.StatusCode)
	}
}

func TestAuditReadSurface(t *testing.T) {
	g, _, _, _ := testGate(t)
	postAdmission(t, g, admissionBody("alice"))
	srv := httptest.NewServer(Handler(g))
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/v1/audit/tail?n=5")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Decisions []audit.Projection `json:"decisions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if len(out.Decisions) != 1 || out.Decisions[0].PolicySetHash == "" {
		t.Fatalf("tail: %+v", out)
	}

	resp2, err := http.Get(srv.URL + "/v1/audit/verify")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var v map[string]any
	if err := json.NewDecoder(resp2.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if v["valid"] != true {
		t.Errorf("verify: %v", v)
	}
}

func TestBoundaryValidation(t *testing.T) {
	// F-G1: malformed digest/repo never reach record keys, URL paths, or
	// cache keys — fail-closed deny with the explicit cause.
	g, store, _, _ := testGate(t)
	body := admissionBody("alice")
	var req map[string]any
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	obj := req["request"].(map[string]any)
	obj["object"] = json.RawMessage(`{"metadata":{"annotations":{"weftplane.io/digest":"sha256:ZZZ"}},"spec":{"artifact":{"digest":"sha256:pipe|collision","repository":"ghcr.io/acme/hello-sre"}}}`)
	obj["kind"] = map[string]any{"group": "agents.weftplane.io", "kind": "AgentRelease"}
	mutated, _ := json.Marshal(req)

	env := postAdmission(t, g, mutated)
	if env.Response == nil || env.Response.Allowed {
		t.Fatal("want deny for malformed digest")
	}
	if !strings.Contains(env.Response.Status.Message, "malformed") {
		t.Errorf("message = %q", env.Response.Status.Message)
	}
	if err := store.Verify(); err != nil {
		t.Fatalf("chain: %v", err)
	}
	if row := mustTail(t, store, 1)[0]; row.Reason != audit.ReasonFailClosedInputs {
		t.Errorf("reason = %q", row.Reason)
	}

	// Malformed repo likewise.
	obj["object"] = json.RawMessage(`{"metadata":{"annotations":{"weftplane.io/digest":"` + testDigest + `"}},"spec":{"artifact":{"digest":"` + testDigest + `","repository":"ghcr.io/ACME/hello sre"}}}`)
	mutated, _ = json.Marshal(req)
	env = postAdmission(t, g, mutated)
	if env.Response == nil || env.Response.Allowed {
		t.Fatal("want deny for malformed repo")
	}
	if !strings.Contains(env.Response.Status.Message, "repository") {
		t.Errorf("message = %q", env.Response.Status.Message)
	}
}

func TestSpecProbes(t *testing.T) {
	obj := json.RawMessage(`{"spec":{"artifact":{"digest":"sha256:a","repository":"r.io/a"}}}`)
	if specDigest(obj) != "sha256:a" || specRepo(obj) != "r.io/a" {
		t.Errorf("probes: %q %q", specDigest(obj), specRepo(obj))
	}
	if specDigest(json.RawMessage(`{}`)) != "" {
		t.Error("empty probe must be empty")
	}
}

func containsStr(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}
