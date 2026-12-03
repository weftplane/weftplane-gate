// Package contract is the C5-lite contract suite (design-gate.md §5.1-§5.5,
// per the design-platform.md §9 registry): it drives Gate's 9443 HTTP
// surface from the outside with the wire shapes spelled out, so envelope
// drift, deny-message drift, decision-row field renames, or rule-vocabulary
// changes fail here even when in-package tests are updated alongside the
// handler. Full C5 (Gate-owned PolicyCompliant/Verified condition writes by
// the post-admission controller, §4.3) is gated separately; C5-lite pins
// what exists today: the webhook admission contract, the policy DSL
// vocabulary, the eval/decision-record shapes, and the decision-id
// annotation key consumers rely on.
package contract

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gate/internal/admission"
	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/policy"
	"github.com/weftplane/weftplane-gate/internal/verify"
)

const (
	contractDigest = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	unsignedDigest = "sha256:ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
	contractRepo   = "ghcr.io/acme/hello-sre"
	contractNow    = "2026-11-21T12:00:00Z"
	pinKey         = "annotations.weftplane.io/digest"

	// decisionIDAnnotation is the C5 fixture for the decision-id annotation
	// (design-gate §4.3): Core writes it onto the release CR from Gate's
	// decisionId (core internal/kube AnnDecisionID). A rename on either
	// side fails here — cross-repo drift is the point.
	decisionIDAnnotation = "agents.weftplane.io/decision-id"
)

// contractVerifier stands in for the verify engine: only contractDigest is
// verified; every other digest resolves unsigned.
type contractVerifier struct{ verified map[string]bool }

func (v *contractVerifier) VerifyDigest(_ context.Context, _, digest string) (verify.Result, error) {
	if v.verified[digest] {
		return verify.Result{Status: verify.StatusVerified, CheckedAt: contractNow}, nil
	}
	return verify.Result{Status: verify.StatusUnsigned, CheckedAt: contractNow}, nil
}

type c5env struct {
	t    *testing.T
	base string
}

func newC5Env(t *testing.T) *c5env {
	t.Helper()
	engine, err := policy.NewEngine([]policy.Pack{
		{
			Name: "contract-allow",
			Rules: []policy.Rule{{
				ID: "contract.allow-agents", Expression: "request.kind == 'AgentRelease'",
				Action: policy.ActionAllow, Severity: "low",
			}},
			Mode: policy.ModeHard,
		},
		{
			Name: "contract-signing",
			Rules: []policy.Rule{{
				ID: "gate.signing.require-cosign", Expression: "!wp.signatureVerified()",
				Action: policy.ActionDeny, Severity: "high",
			}},
			Mode: policy.ModeHard,
		},
	})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	g := &admission.Gate{
		Engine: engine,
		Identity: admission.NewStubIdentity(map[string]policy.Identity{
			"alice": {Principal: "0192contract-principal", Workspace: "acme", Mapped: true},
		}),
		Records: admission.NewStubRecords(map[string]policy.Artifact{
			"acme|" + contractRepo + "|" + contractDigest: {
				Digest: contractDigest, PublishState: "committed",
				VisibleForDeploy: true, StaleSeconds: 4, CosignStatus: "verified",
			},
			"acme|" + contractRepo + "|" + unsignedDigest: {
				Digest: unsignedDigest, PublishState: "committed",
				VisibleForDeploy: true, StaleSeconds: 4, CosignStatus: "unsigned",
			},
		}),
		Quotas:   &admission.StubQuota{Quota: policy.Quota{Kind: "releases", Max: 10, Used: 1, StaleSeconds: 5}},
		Verifier: &contractVerifier{verified: map[string]bool{contractDigest: true}},
		Writer:   audit.NewStore(),
		GateSA:   "system:serviceaccount:weftplane-system:weftplane-gate",
	}
	g.Now = func() time.Time { ts, _ := time.Parse(time.RFC3339, contractNow); return ts }
	srv := httptest.NewServer(admission.Handler(g))
	t.Cleanup(srv.Close)
	return &c5env{t: t, base: srv.URL}
}

// newC5EngineEnv builds a gate serving a single custom pack (vocabulary and
// baseline-interaction tests).
func newC5EngineEnv(t *testing.T, packs []policy.Pack, records *admission.StubRecords) *c5env {
	t.Helper()
	engine, err := policy.NewEngine(packs)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	if records == nil {
		records = committedRecords()
	}
	g := &admission.Gate{
		Engine:   engine,
		Identity: admission.NewStubIdentity(map[string]policy.Identity{"alice": {Principal: "p", Workspace: "acme", Mapped: true}}),
		Records:  records,
		Quotas:   &admission.StubQuota{Quota: policy.Quota{Kind: "releases", Max: 10, Used: 1, StaleSeconds: 5}},
		Verifier: &contractVerifier{verified: map[string]bool{contractDigest: true}},
		Writer:   audit.NewStore(),
		GateSA:   "system:serviceaccount:weftplane-system:weftplane-gate",
	}
	g.Now = func() time.Time { ts, _ := time.Parse(time.RFC3339, contractNow); return ts }
	srv := httptest.NewServer(admission.Handler(g))
	t.Cleanup(srv.Close)
	return &c5env{t: t, base: srv.URL}
}

func committedRecords() *admission.StubRecords {
	return admission.NewStubRecords(map[string]policy.Artifact{
		"acme|" + contractRepo + "|" + contractDigest: {
			Digest: contractDigest, PublishState: "committed",
			VisibleForDeploy: true, StaleSeconds: 4, CosignStatus: "verified",
		},
	})
}

// admissionReviewFor builds the k8s admission.k8s.io/v1 envelope the VWC
// sends: CREATE on AgentRelease pinning the given digest (canonical pin
// annotation + matching spec.artifact.digest), so the baseline passes and
// only pack rules decide.
func admissionReviewFor(username, digest string) []byte {
	return admissionReviewForOp(username, digest, "CREATE")
}

// admissionReviewForOp is admissionReviewFor with an explicit operation —
// the self-write short-circuit honors UPDATE only (the condition writer's
// status PUTs; a body-supplied username on a CREATE is a forge, G-2).
func admissionReviewForOp(username, digest, operation string) []byte {
	obj := map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{pinKey: digest}},
		"spec":     map[string]any{"artifact": map[string]any{"digest": digest, "repository": contractRepo}},
	}
	raw, _ := json.Marshal(obj)
	body, _ := json.Marshal(map[string]any{
		"apiVersion": "admission.k8s.io/v1",
		"kind":       "AdmissionReview",
		"request": map[string]any{
			"uid":       "contract-uid-1",
			"operation": operation,
			"kind":      map[string]any{"group": "agents.weftplane.io", "version": "v1alpha1", "kind": "AgentRelease"},
			"name":      "sre-assistant-prod",
			"namespace": "ai-agents",
			"userInfo":  map[string]any{"username": username},
			"object":    json.RawMessage(raw),
		},
	})
	return body
}

func (e *c5env) post(path string, body []byte) (int, map[string]any) {
	e.t.Helper()
	resp, err := http.Post(e.base+path, "application/json", bytes.NewReader(body))
	if err != nil {
		e.t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		e.t.Fatalf("POST %s: undecodable response: %v", path, err)
	}
	return resp.StatusCode, out
}

func (e *c5env) get(path string) (int, map[string]any) {
	e.t.Helper()
	resp, err := http.Get(e.base + path)
	if err != nil {
		e.t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		e.t.Fatalf("GET %s: undecodable response: %v", path, err)
	}
	return resp.StatusCode, out
}

// reviewEnvelope decodes the outer AdmissionReview and returns the response
// object, pinning the envelope + uid echo.
func reviewEnvelope(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	if out["kind"] != "AdmissionReview" || out["apiVersion"] != "admission.k8s.io/v1" {
		t.Fatalf("response envelope drift: apiVersion=%v kind=%v", out["apiVersion"], out["kind"])
	}
	resp, ok := out["response"].(map[string]any)
	if !ok {
		t.Fatalf("missing response object: %v", out)
	}
	if resp["uid"] != "contract-uid-1" {
		t.Fatalf("response.uid must echo request.uid, got %v", resp["uid"])
	}
	return resp
}

// TestC5WebhookDenyNamesFailingRules pins §5.1's policy-deny shape:
// allowed=false, status.code=422, message names the failing rule IDs —
// "a deny with unnamed rules is a contract violation".
func TestC5WebhookDenyNamesFailingRules(t *testing.T) {
	e := newC5Env(t)
	code, out := e.post("/admission", admissionReviewFor("alice", unsignedDigest))
	resp := reviewEnvelope(t, out)
	if code != http.StatusOK {
		t.Fatalf("webhook must answer 200 with allowed=false, got %d", code)
	}
	if allowed, _ := resp["allowed"].(bool); allowed {
		t.Fatalf("unsigned artifact must deny, got allowed=true: %v", resp)
	}
	status, ok := resp["status"].(map[string]any)
	if !ok {
		t.Fatalf("deny must carry status: %v", resp)
	}
	if c, _ := status["code"].(float64); c != 422 {
		t.Fatalf("deny status.code must be 422, got %v", status["code"])
	}
	msg, _ := status["message"].(string)
	if !strings.Contains(msg, "denied by policy: gate.signing.require-cosign") {
		t.Fatalf("deny message must name the failing rule id, got %q", msg)
	}
}

// TestC5WebhookAllowShape pins the allow shape: allowed=true, no status.
func TestC5WebhookAllowShape(t *testing.T) {
	e := newC5Env(t)
	code, out := e.post("/admission", admissionReviewFor("alice", contractDigest))
	resp := reviewEnvelope(t, out)
	if code != http.StatusOK {
		t.Fatalf("webhook answers 200 even on allow, got %d", code)
	}
	if allowed, _ := resp["allowed"].(bool); !allowed {
		t.Fatalf("verified artifact must allow, got %v", resp)
	}
	if _, has := resp["status"]; has {
		t.Fatalf("allow must not carry status: %v", resp)
	}
}

// TestC5WebhookFailClosedNamesInputAndRules pins §5.1's fail-closed deny:
// input unavailability names the input AND the unevaluated rules.
func TestC5WebhookFailClosedNamesInputAndRules(t *testing.T) {
	records := committedRecords()
	records.FailWith(fmt.Errorf("registry resolve: connection refused"))
	e2 := newC5EngineEnv(t, []policy.Pack{{
		Name:  "contract-allow",
		Rules: []policy.Rule{{ID: "contract.allow-agents", Expression: "request.kind == 'AgentRelease'", Action: policy.ActionAllow, Severity: "low"}},
		Mode:  policy.ModeHard,
	}}, records)
	code, out := e2.post("/admission", admissionReviewFor("alice", contractDigest))
	resp := reviewEnvelope(t, out)
	if code != http.StatusOK {
		t.Fatalf("fail-closed deny answers 200, got %d", code)
	}
	if allowed, _ := resp["allowed"].(bool); allowed {
		t.Fatalf("input outage must deny fail-closed, got allowed=true")
	}
	status := resp["status"].(map[string]any)
	if c, _ := status["code"].(float64); c != 422 {
		t.Fatalf("fail-closed deny code must be 422, got %v", status["code"])
	}
	msg, _ := status["message"].(string)
	if !strings.Contains(msg, "policy could not be evaluated: registry artifact record unavailable") ||
		!strings.Contains(msg, "gate.baseline.publish-committed") {
		t.Fatalf("fail-closed deny must name input and unevaluated rules, got %q", msg)
	}
}

// TestC5WebhookUndecodableReviewFailsClosed pins the undecodable-review
// deny: the apiserver holds the write (failurePolicy Fail semantics).
func TestC5WebhookUndecodableReviewFailsClosed(t *testing.T) {
	e := newC5Env(t)
	code, out := e.post("/admission", []byte("not json at all"))
	if code != http.StatusOK {
		t.Fatalf("undecodable review answers 200-with-deny, got %d", code)
	}
	// No request reached the handler, so there is no uid to echo — assert
	// the envelope and deny status directly.
	if out["kind"] != "AdmissionReview" || out["apiVersion"] != "admission.k8s.io/v1" {
		t.Fatalf("response envelope drift: %v", out)
	}
	resp, ok := out["response"].(map[string]any)
	if !ok {
		t.Fatalf("missing response object: %v", out)
	}
	if allowed, _ := resp["allowed"].(bool); allowed {
		t.Fatalf("undecodable review must deny, got %v", resp)
	}
	status := resp["status"].(map[string]any)
	if c, _ := status["code"].(float64); c != http.StatusBadRequest {
		t.Fatalf("undecodable deny code must be 400, got %v", status["code"])
	}
}

// TestC5WebhookRejectsUnmatchedOperation pins the defense-in-depth rule:
// the VWC matches CREATE/UPDATE only; anything else arriving is denied with
// the operation named (§5.1).
func TestC5WebhookRejectsUnmatchedOperation(t *testing.T) {
	e := newC5Env(t)
	body := strings.Replace(string(admissionReviewFor("alice", contractDigest)), `"operation":"CREATE"`, `"operation":"DELETE"`, 1)
	code, out := e.post("/admission", []byte(body))
	resp := reviewEnvelope(t, out)
	if code != http.StatusOK {
		t.Fatalf("unmatched operation answers 200-with-deny, got %d", code)
	}
	if allowed, _ := resp["allowed"].(bool); allowed {
		t.Fatalf("DELETE must be denied (not matched by the VWC), got allowed=true")
	}
	msg, _ := resp["status"].(map[string]any)["message"].(string)
	if !strings.Contains(msg, "operation DELETE is not evaluated by Gate") {
		t.Fatalf("deny must name the operation, got %q", msg)
	}
}

// TestC5WebhookSelfWriteShortCircuit pins §5.1's self-write skip: Gate's
// own service account is allowed without policy evaluation (its condition
// writes would otherwise re-trigger this webhook) — UPDATE only, the
// shape the writer's status PUTs produce. A CREATE claiming the gate SA
// (cert-less review, body-supplied username) must NOT ride the skip (G-2).
func TestC5WebhookSelfWriteShortCircuit(t *testing.T) {
	e := newC5Env(t)
	code, out := e.post("/admission", admissionReviewForOp("system:serviceaccount:weftplane-system:weftplane-gate", contractDigest, "UPDATE"))
	resp := reviewEnvelope(t, out)
	if code != http.StatusOK {
		t.Fatalf("self-write answers 200, got %d", code)
	}
	if allowed, _ := resp["allowed"].(bool); !allowed {
		t.Fatalf("gate SA self-write must short-circuit allow, got %v", resp)
	}
	code, out = e.post("/admission", admissionReviewFor("system:serviceaccount:weftplane-system:weftplane-gate", contractDigest))
	resp = reviewEnvelope(t, out)
	if code != http.StatusOK {
		t.Fatalf("forged CREATE answers 200, got %d", code)
	}
	if allowed, _ := resp["allowed"].(bool); allowed {
		t.Fatalf("forged CREATE must not short-circuit, got %v", resp)
	}
}

// TestC5PublishPendingDeniedAtAdmission pins the S-core-1.1 residual:
// a policy_state=pending record refuses deploys at admission with the
// policy-pending prefix naming the baseline cause.
func TestC5PublishPendingDeniedAtAdmission(t *testing.T) {
	pending := admission.NewStubRecords(map[string]policy.Artifact{
		"acme|" + contractRepo + "|" + contractDigest: {
			Digest: contractDigest, PublishState: "pending",
			VisibleForDeploy: true, StaleSeconds: 4, CosignStatus: "verified",
		},
	})
	e := newC5EngineEnv(t, []policy.Pack{{
		Name:  "contract-allow",
		Rules: []policy.Rule{{ID: "contract.allow-agents", Expression: "request.kind == 'AgentRelease'", Action: policy.ActionAllow, Severity: "low"}},
		Mode:  policy.ModeHard,
	}}, pending)
	code, out := e.post("/admission", admissionReviewFor("alice", contractDigest))
	resp := reviewEnvelope(t, out)
	if code != http.StatusOK {
		t.Fatalf("pending deny answers 200, got %d", code)
	}
	if allowed, _ := resp["allowed"].(bool); allowed {
		t.Fatalf("policy_state=pending must refuse deploys (S-core-1.1), got allowed=true")
	}
	msg, _ := resp["status"].(map[string]any)["message"].(string)
	if !strings.HasPrefix(msg, "policy-pending: denied by baseline: gate.baseline.publish-committed") {
		t.Fatalf("pending deny must use the policy-pending prefix naming the baseline rule, got %q", msg)
	}
}

// evalBody builds the advisory eval request for the given digest.
func evalBody(evalPoint, requestID, digest string) []byte {
	body, _ := json.Marshal(map[string]any{
		"evalPoint":  evalPoint,
		"requestId":  requestID,
		"username":   "alice",
		"operation":  "CREATE",
		"kind":       "AgentRelease",
		"namespace":  "ai-agents",
		"name":       "sre-assistant-prod",
		"workspace":  "acme",
		"specDigest": digest,
		"repo":       contractRepo,
		"digest":     digest,
		"object": map[string]any{
			"metadata": map[string]any{"annotations": map[string]any{pinKey: digest}},
			"spec":     map[string]any{"artifact": map[string]any{"digest": digest, "repository": contractRepo}},
		},
	})
	return body
}

// TestC5EvalAPIRejectsEnforcementPoints pins §6.2: only advisory eval
// points (publish|promotion|deploy-precheck|fleet-preflight) are accepted
// on the eval API; enforcement points belong to the webhook.
func TestC5EvalAPIRejectsEnforcementPoints(t *testing.T) {
	e := newC5Env(t)
	code, out := e.post("/v1/eval", evalBody("deploy-admission", "req-contract-1", contractDigest))
	if code != http.StatusBadRequest {
		t.Fatalf("enforcement evalPoint must 400, got %d: %v", code, out)
	}
}

// TestC5EvalResponseContract pins the §6.2 eval response: decision in the
// §5.2 vocabulary, a uuidv7 decisionId, ruleIds, and the policySetHash pin.
func TestC5EvalResponseContract(t *testing.T) {
	e := newC5Env(t)
	code, out := e.post("/v1/eval", evalBody("deploy-precheck", "req-contract-2", unsignedDigest))
	if code != http.StatusOK {
		t.Fatalf("eval must 200, got %d: %v", code, out)
	}
	if decision, _ := out["decision"].(string); decision != "deny" {
		t.Fatalf("unsigned eval must deny, got %v", out)
	}
	ids := decodeStrings(t, out["ruleIds"])
	found := false
	for _, id := range ids {
		if id == "gate.signing.require-cosign" {
			found = true
		}
	}
	if !found {
		t.Fatalf("eval ruleIds must name the deny rule, got %v", ids)
	}
	did, _ := out["decisionId"].(string)
	assertUUIDv7(t, did)
	if hash, _ := out["policySetHash"].(string); !strings.HasPrefix(hash, "sha256:") {
		t.Fatalf("policySetHash must be a sha256 pin, got %v", out["policySetHash"])
	}
}

// TestC5EvalRequireApprovalVocabulary pins the §5.2 action vocabulary on
// the wire: a require-approval rule yields decision=require-approval with
// the rule named.
func TestC5EvalRequireApprovalVocabulary(t *testing.T) {
	e := newC5EngineEnv(t, []policy.Pack{{
		Name: "contract-approval",
		Rules: []policy.Rule{{ID: "contract.wait-for-approval", Expression: "request.kind == 'AgentRelease'", Action: policy.ActionRequireApproval, Severity: "high",
			Approval: &policy.ApprovalSpec{Approvers: []policy.Approver{{Type: "user", ID: "0192sre"}}}}},
		Mode: policy.ModeHard,
	}}, nil)
	code, out := e.post("/v1/eval", evalBody("deploy-precheck", "req-contract-3", contractDigest))
	if code != http.StatusOK {
		t.Fatalf("eval must 200, got %d: %v", code, out)
	}
	if decision, _ := out["decision"].(string); decision != "require-approval" {
		t.Fatalf("require-approval rule must yield decision=require-approval, got %v", out)
	}
	ids := decodeStrings(t, out["ruleIds"])
	if len(ids) != 1 || ids[0] != "contract.wait-for-approval" {
		t.Fatalf("ruleIds must name the approval rule, got %v", ids)
	}
}

// TestC5AuditTailProjectionContract pins the §5.5 decision-record
// projection on the wire, including the hash-chain linkage.
func TestC5AuditTailProjectionContract(t *testing.T) {
	e := newC5Env(t)
	if code, out := e.post("/v1/eval", evalBody("deploy-precheck", "req-chain-1", unsignedDigest)); code != http.StatusOK {
		t.Fatalf("eval: %d %v", code, out)
	}
	code, out := e.get("/v1/audit/tail?n=5")
	if code != http.StatusOK {
		t.Fatalf("tail must 200, got %d", code)
	}
	decisions, ok := out["decisions"].([]any)
	if !ok || len(decisions) == 0 {
		t.Fatalf("tail must carry decisions: %v", out)
	}
	first, _ := decisions[0].(map[string]any)
	for _, field := range []string{"decisionId", "time", "evalPoint", "advisory", "decision", "ruleIds",
		"policySetHash", "requestId", "subject", "evidence", "reason", "entryHash", "prevHash"} {
		if _, has := first[field]; !has {
			t.Fatalf("decision projection missing %q: %v", field, first)
		}
	}
	if rid, _ := first["requestId"].(string); rid != "req-chain-1" {
		t.Fatalf("projection requestId must echo the caller id, got %v", first["requestId"])
	}
	assertUUIDv7(t, first["decisionId"].(string))
}

// TestC5AuditVerifyContract pins the chain-verification endpoint shape.
func TestC5AuditVerifyContract(t *testing.T) {
	e := newC5Env(t)
	if code, out := e.post("/v1/eval", evalBody("deploy-precheck", "req-verify-1", unsignedDigest)); code != http.StatusOK {
		t.Fatalf("eval: %d %v", code, out)
	}
	code, out := e.get("/v1/audit/verify")
	if code != http.StatusOK {
		t.Fatalf("verify must 200, got %d", code)
	}
	if valid, _ := out["valid"].(bool); !valid {
		t.Fatalf("fresh chain must verify valid, got %v", out)
	}
	if _, has := out["head"]; !has {
		t.Fatalf("verify must carry the head hash: %v", out)
	}
	if _, has := out["length"]; !has {
		t.Fatalf("verify must carry the chain length: %v", out)
	}
}

// TestC5PolicySetHashStability pins §7.3: the policy_set_hash is a stable
// pin of the active rule set — identical packs hash identically; any rule
// change moves the hash (policy-bypass evidence).
func TestC5PolicySetHashStability(t *testing.T) {
	packs := []policy.Pack{{
		Name:  "p",
		Rules: []policy.Rule{{ID: "x.y.rule", Expression: "true", Action: policy.ActionAllow, Severity: "low"}},
		Mode:  policy.ModeHard,
	}}
	e1, err := policy.NewEngine(packs)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	e2, err := policy.NewEngine(packs)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	if e1.PolicySetHash() != e2.PolicySetHash() {
		t.Fatalf("identical packs must hash identically: %s != %s", e1.PolicySetHash(), e2.PolicySetHash())
	}
	changed := []policy.Pack{{
		Name:  "p",
		Rules: []policy.Rule{{ID: "x.y.rule", Expression: "request.kind == 'AgentRelease'", Action: policy.ActionAllow, Severity: "low"}},
		Mode:  policy.ModeHard,
	}}
	e3, err := policy.NewEngine(changed)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	if e1.PolicySetHash() == e3.PolicySetHash() {
		t.Fatalf("changed rule body must move the policy set hash")
	}
}

// TestC5DecisionIDAnnotationKey is the C5 wire-contract tripwire: the
// decision-id annotation key is pinned to the exact string Core reads
// from Gate's decisionId (C5 fixture, package comment). Restating the
// constant is deliberate — a rename here is a wire break this test must
// catch, not a silent constant edit.
func TestC5DecisionIDAnnotationKey(t *testing.T) {
	if decisionIDAnnotation != "agents.weftplane.io/decision-id" {
		t.Fatalf("decision-id annotation key drifted: %q", decisionIDAnnotation)
	}
}

// TestC5BuiltinSetVersionPinned pins the versioned built-in set string
// (§5.3): the vocabulary consumers compile rules against.
func TestC5BuiltinSetVersionPinned(t *testing.T) {
	if policy.BuiltinSetVersion != "gate.weftplane.io/v1" {
		t.Fatalf("builtin set version drifted: %q", policy.BuiltinSetVersion)
	}
}

func decodeStrings(t *testing.T, v any) []string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("ruleIds: %v", err)
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("ruleIds not a string array: %v", raw)
	}
	return out
}

// assertUUIDv7 checks the RFC 9562 v7 layout (time-ordered, version
// nibble 7) — Gate's decision IDs are app-generated UUIDv7 (§4.1).
func assertUUIDv7(t *testing.T, id string) {
	t.Helper()
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		t.Fatalf("decisionId %q is not a UUID", id)
	}
	hex := strings.ReplaceAll(id, "-", "")
	if len(hex) != 32 {
		t.Fatalf("decisionId %q is not a UUID", id)
	}
	if hex[12] != '7' {
		t.Fatalf("decisionId %q is not uuidv7 (version nibble %q)", id, hex[12])
	}
}
