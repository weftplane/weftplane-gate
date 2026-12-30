package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	anchorsvc "github.com/weftplane/weftplane-gate/internal/anchor"
	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/metrics"
	"github.com/weftplane/weftplane-gate/internal/runtimepolicy"
)

type ratioRecords struct {
	*StubRecords
	ratio float64
}

func (r ratioRecords) CacheHitRatio() float64 { return r.ratio }

func renderMetrics(t *testing.T, m *metrics.Gate) string {
	t.Helper()
	var b bytes.Buffer
	if err := m.Render(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestDisableEnforcementTransformsBindingAdmission(t *testing.T) {
	g, store, svc := approvalBindingGate(t)
	g.DisableEnforcement = true
	v, err := g.Admit(context.Background(), bindEval(nil))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow {
		t.Fatalf("decision = %q, want allow under gate.enforced=false", v.Decision)
	}
	if v.WouldDecision != audit.DecisionRequireApproval {
		t.Fatalf("wouldDecision = %q, want require-approval", v.WouldDecision)
	}
	if len(v.WouldRuleIDs) == 0 || v.WouldRuleIDs[0] != "r.req" {
		t.Fatalf("wouldRuleIds = %v", v.WouldRuleIDs)
	}
	if len(v.RuleIDs) != 0 {
		t.Fatalf("binding ruleIds must be cleared, got %v", v.RuleIDs)
	}
	if v.Reason != audit.ReasonApproved || !strings.Contains(v.Message, "enforcement disabled") || !strings.Contains(v.Message, audit.DecisionRequireApproval) {
		t.Fatalf("verdict = %+v", v)
	}
	if got, _ := svc.Store.List(); len(got) != 0 {
		t.Fatalf("gate.enforced=false must not bind approvals, got %+v", got)
	}
	rows := mustTail(t, store, 10)
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want one advisory row", len(rows))
	}
	row := rows[0]
	if !row.Advisory || row.Decision != audit.DecisionAllow || row.WouldDecision != audit.DecisionRequireApproval || row.Reason != audit.ReasonApproved {
		t.Fatalf("row = %+v", row)
	}
	if len(row.RuleIDs) != 0 {
		t.Fatalf("row ruleIds = %v, want empty", row.RuleIDs)
	}
	var ev map[string]any
	if err := json.Unmarshal(row.Evidence, &ev); err != nil {
		t.Fatal(err)
	}
	ids, _ := ev["wouldRuleIds"].([]any)
	if len(ids) != 1 || ids[0] != "r.req" {
		t.Fatalf("evidence wouldRuleIds = %v", ev["wouldRuleIds"])
	}
	if err := store.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestDisableEnforcementTransformsPreEvaluationDeny(t *testing.T) {
	g, store, _, records := testGate(t)
	g.DisableEnforcement = true
	records.FailWith(errors.New("registry down"))
	v, err := g.Admit(context.Background(), bindEval(nil))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow || v.WouldDecision != audit.DecisionDeny || v.Reason != audit.ReasonApproved {
		t.Fatalf("verdict = %+v", v)
	}
	if len(v.WouldRuleIDs) == 0 || len(v.RuleIDs) != 0 {
		t.Fatalf("ruleIds would=%v binding=%v", v.WouldRuleIDs, v.RuleIDs)
	}
	rows := mustTail(t, store, 10)
	if len(rows) != 1 {
		t.Fatalf("rows = %d", len(rows))
	}
	row := rows[0]
	if !row.Advisory || row.Decision != audit.DecisionAllow || row.WouldDecision != audit.DecisionDeny || row.Reason != audit.ReasonApproved {
		t.Fatalf("row = %+v", row)
	}
	var ev map[string]any
	if err := json.Unmarshal(row.Evidence, &ev); err != nil {
		t.Fatal(err)
	}
	ids, _ := ev["wouldRuleIds"].([]any)
	if len(ids) != len(v.WouldRuleIDs) {
		t.Fatalf("evidence wouldRuleIds = %v, want %v", ids, v.WouldRuleIDs)
	}
	if _, ok := ev["inputUnavailable"]; !ok {
		t.Fatalf("evidence missing inputUnavailable: %v", ev)
	}
}

func TestAnchorFreshnessFailsClosed(t *testing.T) {
	g, store, _, _ := testGate(t)
	g.AnchorFreshness = func() error { return errors.New("head unanchored for 26h0m0s") }
	v, err := g.Admit(context.Background(), bindEval(nil))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionDeny || v.Reason != audit.ReasonFailClosedAudit || v.Severity != "critical" {
		t.Fatalf("verdict = %+v", v)
	}
	if !strings.Contains(v.Message, "unanchored beyond grace window") || v.PolicySetHash == "" || v.DecisionID == "" {
		t.Fatalf("verdict fields = %+v", v)
	}
	rows := mustTail(t, store, 10)
	if len(rows) != 1 || rows[0].Decision != audit.DecisionDeny || rows[0].Reason != audit.ReasonFailClosedAudit {
		t.Fatalf("rows = %+v", rows)
	}
	var ev map[string]any
	if err := json.Unmarshal(rows[0].Evidence, &ev); err != nil {
		t.Fatal(err)
	}
	if ev["anchorFreshness"] != "head unanchored for 26h0m0s" {
		t.Fatalf("evidence = %v", ev)
	}
	if err := store.Verify(); err != nil {
		t.Fatal(err)
	}

	// Dry-run answers the deny without touching the chain.
	dry := bindEval(nil)
	dry.DryRun = true
	dv, err := g.Admit(context.Background(), dry)
	if err != nil {
		t.Fatal(err)
	}
	if dv.Decision != audit.DecisionDeny || dv.Reason != audit.ReasonFailClosedAudit || dv.DecisionID != "" {
		t.Fatalf("dry-run verdict = %+v", dv)
	}
	if len(mustTail(t, store, 10)) != 1 {
		t.Fatal("dry-run must not record a row")
	}

	// Advisory eval is not a binding admission and skips the freshness gate.
	adv := bindEval(nil)
	adv.EvalPoint = audit.EvalPublish
	av, err := g.Evaluate(context.Background(), adv)
	if err != nil {
		t.Fatal(err)
	}
	if av.Reason == audit.ReasonFailClosedAudit || av.Decision != audit.DecisionAllow {
		t.Fatalf("advisory eval must skip anchoring freshness: %+v", av)
	}

	// A failed freshness row write still denies fail-closed-audit.
	g.Writer = &failingWriter{err: errors.New("db down")}
	fv, err := g.Admit(context.Background(), bindEval(nil))
	if err != nil {
		t.Fatal(err)
	}
	if fv.Decision != audit.DecisionDeny || fv.Reason != audit.ReasonFailClosedAudit || !strings.Contains(fv.Message, "audit write failed") {
		t.Fatalf("write-failure verdict = %+v", fv)
	}
}

func TestAnchorFreshnessRespectsDisableEnforcement(t *testing.T) {
	g, store, _, _ := testGate(t)
	g.AnchorFreshness = func() error { return errors.New("unanchored") }
	g.DisableEnforcement = true
	v, err := g.Admit(context.Background(), bindEval(nil))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow || v.WouldDecision != audit.DecisionDeny || v.Reason != audit.ReasonApproved {
		t.Fatalf("verdict = %+v", v)
	}
	rows := mustTail(t, store, 10)
	if len(rows) != 1 || !rows[0].Advisory || rows[0].Decision != audit.DecisionAllow || rows[0].WouldDecision != audit.DecisionDeny {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestGateMetricsWiring(t *testing.T) {
	g, _, _, records := testGate(t)
	g.Metrics = metrics.NewGate()
	g.Records = ratioRecords{StubRecords: records, ratio: 0.75}
	v, err := g.Admit(context.Background(), bindEval(nil))
	if err != nil || v.Decision != audit.DecisionAllow {
		t.Fatalf("admit = %+v, %v", v, err)
	}
	out := renderMetrics(t, g.Metrics)
	for _, want := range []string{
		`gate_enforced 1`,
		`gate_admission_decisions_total{decision="allow",eval_point="deploy-admission",reason="approved",rule_id="gate.deploy.default-allow"} 1`,
		`gate_admission_duration_seconds_count 1`,
		`gate_input_staleness_seconds{source="registry"} 4`,
		`gate_input_staleness_seconds{source="quota"} 5`,
		`gate_publish_state_cache_hit_ratio 0.75`,
		`gate_policy_compile_errors_total 0`,
		`gate_rego_eval_errors_total 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics missing %q:\n%s", want, out)
		}
	}

	g.Metrics.SetEnforced(false)
	g.Metrics.IncVerificationFailure()
	g.Metrics.SetPolicyActiveSetHash("sha256:aaaa")
	g.Metrics.SetPolicyActiveSetHash("sha256:bbbb")
	out = renderMetrics(t, g.Metrics)
	for _, want := range []string{
		`gate_enforced 0`,
		`gate_audit_verification_failures_total 1`,
		`gate_policy_active_set_hash{hash="sha256:bbbb"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "sha256:aaaa") {
		t.Errorf("superseded policy hash series must be deleted:\n%s", out)
	}

	// Advisory evals count decisions but never observe binding latency.
	g.Metrics = metrics.NewGate()
	adv := bindEval(nil)
	adv.EvalPoint = audit.EvalPublish
	if av, err := g.Evaluate(context.Background(), adv); err != nil || av.Decision != audit.DecisionAllow {
		t.Fatalf("eval = %+v, %v", av, err)
	}
	out = renderMetrics(t, g.Metrics)
	if !strings.Contains(out, `gate_admission_decisions_total{decision="would-allow",eval_point="publish",reason="approved",rule_id="gate.deploy.default-allow"} 1`) {
		t.Errorf("advisory decision metric missing:\n%s", out)
	}
	if strings.Contains(out, "gate_admission_duration_seconds") {
		t.Errorf("advisory eval must not observe binding duration:\n%s", out)
	}

	// Policy compile failures increment gate_policy_compile_errors_total.
	g.Metrics = metrics.NewGate()
	g.PolicyDocs = runtimepolicy.NewMap()
	g.compilePolicy(&Evaluation{
		Kind: "AgentRelease", Digest: testDigest,
		Subject: audit.Subject{Kind: "AgentRelease", Namespace: "ai-agents", Name: "sre-assistant-prod"},
	}, &Verdict{PolicySetHash: g.Engine.PolicySetHash()})
	out = renderMetrics(t, g.Metrics)
	if !strings.Contains(out, `gate_policy_compile_errors_total 1`) {
		t.Errorf("compile error metric missing:\n%s", out)
	}
}

func TestGateMetricsAdvisoryEnforcementDisabledUsesWouldDecision(t *testing.T) {
	g, _, _ := approvalBindingGate(t)
	g.Metrics = metrics.NewGate()
	g.DisableEnforcement = true
	v, err := g.Admit(context.Background(), bindEval(nil))
	if err != nil || v.WouldDecision != audit.DecisionRequireApproval {
		t.Fatalf("admit = %+v, %v", v, err)
	}
	out := renderMetrics(t, g.Metrics)
	want := `gate_admission_decisions_total{decision="would-require-approval",eval_point="deploy-admission",reason="approval-pending",rule_id="r.req"} 1`
	if !strings.Contains(out, want) {
		t.Errorf("would-decision metric missing %q:\n%s", want, out)
	}
	if strings.Contains(out, `decision="allow"`) {
		t.Errorf("gate.enforced=false must not label the advisory verdict as allow/approved:\n%s", out)
	}
}

func TestGateMetricsExcludeSelfWrite(t *testing.T) {
	g, store, _, _ := testGate(t)
	g.Metrics = metrics.NewGate()
	env := postAdmission(t, g, admissionUpdateBody(g.GateSA))
	if env.Response == nil || !env.Response.Allowed {
		t.Fatalf("self-write = %+v", env)
	}
	if len(mustTail(t, store, 10)) != 0 {
		t.Fatal("self-write must not record a decision row")
	}
	out := renderMetrics(t, g.Metrics)
	if strings.Contains(out, "gate_admission_decisions_total") || strings.Contains(out, "gate_admission_duration_seconds") {
		t.Errorf("self-write must be excluded from admission metrics:\n%s", out)
	}
}

func TestAuditAnchorsSurface(t *testing.T) {
	g, store, _, _ := testGate(t)
	g.Metrics = metrics.NewGate()
	postAdmission(t, g, admissionBody("alice"))
	rows := mustTail(t, store, 10)
	if len(rows) != 1 {
		t.Fatalf("rows = %d", len(rows))
	}
	row := rows[0]
	base := time.Date(2026, 11, 21, 14, 0, 0, 0, time.UTC)
	a1 := &audit.Anchor{AnchoredAt: base, HeadID: row.ID, HeadHash: row.EntryHash, HeadLength: 1, Sink: "file:/tmp/anchors.jsonl", Receipt: json.RawMessage(`{"seq":1}`)}
	a2 := &audit.Anchor{AnchoredAt: base.Add(time.Hour), HeadID: row.ID, HeadHash: bytes.Repeat([]byte{7}, 32), HeadLength: 1, Sink: "file:/tmp/anchors.jsonl"}
	for _, a := range []*audit.Anchor{a1, a2} {
		if err := store.InsertAnchor(a); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(Handler(g))
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/v1/audit/anchors?limit=10")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var out struct {
		Anchors []anchorsvc.Status `json:"anchors"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if len(out.Anchors) != 2 {
		t.Fatalf("anchors = %+v", out.Anchors)
	}
	if out.Anchors[0].ID != a2.ID || !out.Anchors[0].Verifiable || out.Anchors[0].Verified || out.Anchors[0].VerificationError == "" {
		t.Fatalf("mismatched anchor = %+v", out.Anchors[0])
	}
	if out.Anchors[1].ID != a1.ID || !out.Anchors[1].Verifiable || !out.Anchors[1].Verified || string(out.Anchors[1].Receipt) != `{"seq":1}` {
		t.Fatalf("verified anchor = %+v", out.Anchors[1])
	}

	resp2, err := http.Get(srv.URL + "/v1/audit/anchors?limit=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	out.Anchors = nil
	if err := json.NewDecoder(resp2.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if len(out.Anchors) != 1 || out.Anchors[0].ID != a2.ID {
		t.Fatalf("limited anchors = %+v", out.Anchors)
	}

	for _, q := range []string{"limit=abc", "limit=-1", "limit=0", "limit=101"} {
		resp, err := http.Get(srv.URL + "/v1/audit/anchors?" + q)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", q, resp.StatusCode)
		}
	}
	respMax, err := http.Get(srv.URL + "/v1/audit/anchors?limit=100")
	if err != nil {
		t.Fatal(err)
	}
	respMax.Body.Close()
	if respMax.StatusCode != http.StatusOK {
		t.Errorf("limit=100: status = %d, want 200", respMax.StatusCode)
	}

	g.Writer = &failingWriter{err: errors.New("nope")}
	resp3, err := http.Get(srv.URL + "/v1/audit/anchors")
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusNotImplemented {
		t.Fatalf("non-ledger writer status = %d, want 501", resp3.StatusCode)
	}
}
