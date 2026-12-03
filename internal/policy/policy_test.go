package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"cel.dev/cel-go/common/types"

	"github.com/weftplane/weftplane-gate/internal/verify"
)

const testDigest = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

var testNow = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

// goodInputs is a baseline-clean request: mapped identity, pinned digest,
// committed+visible artifact with a fresh view, live quota, verified
// signature, no referrals.
func goodInputs() *Inputs {
	return &Inputs{
		Request: Request{
			Operation:  "CREATE",
			Kind:       "AgentRelease",
			Namespace:  "ai-agents",
			Name:       "sre-assistant-prod",
			Username:   "alice",
			SpecDigest: testDigest,
			Object:     json.RawMessage(`{"metadata":{"annotations":{"weftplane.io/digest":"` + testDigest + `"}}}`),
		},
		Identity: Identity{Principal: "0192abc", Workspace: "acme", Mapped: true},
		Artifact: Artifact{
			Digest:           testDigest,
			Workspace:        "acme",
			PublishState:     "committed",
			VisibleForDeploy: true,
			StaleSeconds:     4,
			Scan:             Scan{Critical: 0, High: 2, ScannedAt: testNow.Add(-2 * time.Hour).Format(time.RFC3339)},
		},
		Quota:           Quota{Kind: "releases", Max: 100, Used: 42, StaleSeconds: 12},
		Now:             testNow,
		VerifyResult:    verify.Result{Status: verify.StatusVerified, CheckedAt: testNow.Format(time.RFC3339)},
		ReferralResults: map[string]verify.Result{},
	}
}

func onePack(t *testing.T, expr, action string) *Engine {
	t.Helper()
	e, err := NewEngine([]Pack{{Rules: []Rule{{
		ID: "test.rule", Expression: expr, Action: Action(action), Severity: "high",
	}}, Mode: ModeHard}})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return e
}

// evalOne evaluates a single allow rule: true => allow, false =>
// default-deny, unevaluated => deny naming the rule.
func evalOne(t *testing.T, expr string) *Result {
	t.Helper()
	res, err := onePack(t, expr, "allow").Evaluate(goodInputs())
	if err != nil {
		t.Fatalf("evaluate(%q): %v", expr, err)
	}
	return res
}

func TestBuiltins(t *testing.T) {
	t.Run("digestPinned", func(t *testing.T) {
		if res := evalOne(t, "wp.digestPinned()"); res.Decision != "allow" {
			t.Errorf("pinned: %s %+v", res.Decision, res)
		}
	})
	t.Run("publishCommitted", func(t *testing.T) {
		if res := evalOne(t, "wp.publishCommitted()"); res.Decision != "allow" {
			t.Errorf("committed: %s", res.Decision)
		}
	})
	t.Run("deployVisible", func(t *testing.T) {
		if res := evalOne(t, "wp.deployVisible()"); res.Decision != "allow" {
			t.Errorf("visible: %s", res.Decision)
		}
	})
	t.Run("signatureVerified", func(t *testing.T) {
		if res := evalOne(t, "wp.signatureVerified()"); res.Decision != "allow" {
			t.Errorf("verified: %s", res.Decision)
		}
		in := goodInputs()
		in.VerifyResult.Status = verify.StatusUntrusted
		res, err := onePack(t, "wp.signatureVerified()", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || res.RuleIDs[0] != RuleDefaultDeny {
			t.Errorf("untrusted: %s %v (want default-deny: rule false, not unevaluated)", res.Decision, res.RuleIDs)
		}
	})
	t.Run("sbomPresent", func(t *testing.T) {
		if res := evalOne(t, "wp.sbomPresent()"); res.Decision != "deny" {
			t.Errorf("no sbom: %s (want default-deny via false)", res.Decision)
		}
		in := goodInputs()
		in.Artifact.SBOMDigest = "sha256:abc"
		res, err := onePack(t, "wp.sbomPresent()", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "allow" {
			t.Errorf("sbom: %s", res.Decision)
		}
	})
	t.Run("scanFresh", func(t *testing.T) {
		if res := evalOne(t, "wp.scanFresh('168h')"); res.Decision != "allow" {
			t.Errorf("fresh scan: %s", res.Decision)
		}
		in := goodInputs()
		in.Artifact.Scan.ScannedAt = testNow.Add(-169 * time.Hour).Format(time.RFC3339)
		res, err := onePack(t, "wp.scanFresh('168h')", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || res.RuleIDs[0] != RuleDefaultDeny {
			t.Errorf("stale scan: %s %v", res.Decision, res.RuleIDs)
		}
		// Boundary: 168h exactly is fresh (<= maxAge).
		in.Artifact.Scan.ScannedAt = testNow.Add(-168 * time.Hour).Format(time.RFC3339)
		if res, err = onePack(t, "wp.scanFresh('168h')", "allow").Evaluate(in); err != nil {
			t.Fatal(err)
		} else if res.Decision != "allow" {
			t.Errorf("168h boundary: %s", res.Decision)
		}
	})
	t.Run("scanFreshUnscannedIsUnevaluated", func(t *testing.T) {
		in := goodInputs()
		in.Artifact.Scan.ScannedAt = ""
		res, err := onePack(t, "wp.scanFresh('168h')", "deny").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || len(res.Unevaluated) != 1 || res.Unevaluated[0].RuleID != "test.rule" {
			t.Errorf("unscanned: %s %+v (want deny naming test.rule)", res.Decision, res.Unevaluated)
		}
		if !strings.Contains(res.Unevaluated[0].Cause, "not yet scanned") {
			t.Errorf("cause = %q", res.Unevaluated[0].Cause)
		}
	})
	t.Run("vulnsBelow", func(t *testing.T) {
		if res := evalOne(t, "wp.vulnsBelow('critical', 0)"); res.Decision != "allow" {
			t.Errorf("0 critical: %s", res.Decision)
		}
		in := goodInputs()
		in.Artifact.Scan.Critical = 1
		res, err := onePack(t, "wp.vulnsBelow('critical', 0)", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || res.RuleIDs[0] != RuleDefaultDeny {
			t.Errorf("1 critical: %s %v", res.Decision, res.RuleIDs)
		}
		// Unknown severity is a runtime error => unevaluated => deny.
		res, err = onePack(t, "wp.vulnsBelow('medium', 0)", "deny").Evaluate(goodInputs())
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || len(res.Unevaluated) != 1 {
			t.Errorf("bad severity: %s %+v", res.Decision, res.Unevaluated)
		}
	})
	t.Run("quotaWithin", func(t *testing.T) {
		if res := evalOne(t, "wp.quotaWithin('releases')"); res.Decision != "allow" {
			t.Errorf("within quota: %s", res.Decision)
		}
		// Unknown quota kind is a runtime error => unevaluated => deny.
		res, err := onePack(t, "wp.quotaWithin('deploys')", "deny").Evaluate(goodInputs())
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || len(res.Unevaluated) != 1 {
			t.Errorf("unknown kind: %s %+v", res.Decision, res.Unevaluated)
		}
		// Stale quota is fail-closed false (not unevaluated); tested
		// directly because the baseline would deny first (quota-within).
		in := goodInputs()
		in.Quota.StaleSeconds = 61
		op := in.funcs()["wp.quotaWithin"]
		v := op("", types.String("releases"))
		if v != types.False {
			t.Errorf("stale quota built-in = %v, want false", v)
		}
	})
	t.Run("nonBoolExpressionIsUnevaluated", func(t *testing.T) {
		res := evalOne(t, "1+1")
		if res.Decision != "deny" || len(res.Unevaluated) != 1 {
			t.Errorf("1+1: %s %+v", res.Decision, res.Unevaluated)
		}
	})
	t.Run("requestObjectReadable", func(t *testing.T) {
		res := evalOne(t, `request.name == "sre-assistant-prod" && request.object.metadata.annotations["weftplane.io/digest"] == artifact.digest`)
		if res.Decision != "allow" {
			t.Errorf("context read: %s %+v", res.Decision, res)
		}
	})
}

func TestBaselineDenials(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Inputs)
		want   string
	}{
		{"unmapped identity", func(in *Inputs) { in.Identity.Mapped = false }, RuleIdentityMapped},
		{"pin mismatch", func(in *Inputs) {
			in.Request.Object = json.RawMessage(`{"metadata":{"annotations":{"weftplane.io/digest":"sha256:deadbeef"}}}`)
		}, RuleDigestPinned},
		{"no spec digest", func(in *Inputs) { in.Request.SpecDigest = "" }, RuleDigestPinned},
		{"publish pending", func(in *Inputs) { in.Artifact.PublishState = "policy-pending" }, RulePublishCommitted},
		{"unknown digest", func(in *Inputs) { in.Artifact.PublishState = "" }, RulePublishCommitted},
		{"stale view", func(in *Inputs) { in.Artifact.StaleSeconds = 61 }, RulePublishCommitted},
		{"tombstoned", func(in *Inputs) { in.Artifact.Tombstoned = true }, RuleNotTombstoned},
		{"not visible", func(in *Inputs) { in.Artifact.VisibleForDeploy = false }, RuleDeployVisible},
		{"quota stale", func(in *Inputs) { in.Quota.StaleSeconds = 120 }, RuleQuotaWithin},
		{"quota exhausted", func(in *Inputs) { in.Quota.Used = 100 }, RuleQuotaWithin},
		{"quota absent", func(in *Inputs) { in.Quota.Kind = "" }, RuleQuotaWithin},
		{"referral unsigned", func(in *Inputs) {
			in.Artifact.Referrals = []Referral{{Kind: "mcp", Name: "github-tools", ResolvedDigest: testDigest}}
		}, RuleReferralsVerified},
		{"referral missing result", func(in *Inputs) {
			in.Artifact.Referrals = []Referral{{Kind: "skill", Name: "triage", ResolvedDigest: "sha256:abc"}}
		}, RuleReferralsVerified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := goodInputs()
			tc.mutate(in)
			res, err := onePack(t, "wp.publishCommitted()", "allow").Evaluate(in)
			if err != nil {
				t.Fatal(err)
			}
			if res.Decision != "deny" {
				t.Fatalf("decision = %s, want deny", res.Decision)
			}
			found := false
			for _, d := range res.Baseline {
				if d.RuleID == tc.want {
					found = true
					if d.Cause == "" {
						t.Error("deny carries no cause")
					}
				}
			}
			if !found {
				t.Errorf("baseline denials %+v missing %s", res.Baseline, tc.want)
			}
		})
	}

	t.Run("stale view denies all view-backed checks", func(t *testing.T) {
		in := goodInputs()
		in.Artifact.StaleSeconds = 61
		res, err := onePack(t, "wp.publishCommitted()", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		var rules []string
		for _, d := range res.Baseline {
			rules = append(rules, d.RuleID)
		}
		for _, want := range []string{RulePublishCommitted, RuleNotTombstoned, RuleDeployVisible} {
			if !contains(rules, want) {
				t.Errorf("missing %s in %v", want, rules)
			}
		}
	})

	t.Run("external referral exempt", func(t *testing.T) {
		in := goodInputs()
		in.Artifact.Referrals = []Referral{{Kind: "mcp", Name: "web-fetch", ResolvedDigest: "sha256:external"}}
		res, err := onePack(t, "wp.publishCommitted()", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "allow" {
			t.Errorf("external referral: %s %+v", res.Decision, res)
		}
	})

	t.Run("verified referral passes", func(t *testing.T) {
		in := goodInputs()
		in.Artifact.Referrals = []Referral{{Kind: "prompt", Name: "sop", ResolvedDigest: testDigest}}
		in.ReferralResults[testDigest] = verify.Result{Status: verify.StatusVerified, CheckedAt: testNow.Format(time.RFC3339)}
		res, err := onePack(t, "wp.publishCommitted()", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "allow" {
			t.Errorf("verified referral: %s %+v", res.Decision, res)
		}
	})

	t.Run("baseline passes clean input", func(t *testing.T) {
		res := evalOne(t, "wp.publishCommitted()")
		if res.Decision != "allow" || len(res.Baseline) != 0 {
			t.Errorf("clean: %s %+v", res.Decision, res)
		}
	})
}

// reqRule is a require-approval rule with its §5.6 approval window — the
// compile contract demands one, and v0.x packs use user refs only.
func reqRule(id, expr string) Rule {
	return Rule{ID: id, Expression: expr, Action: ActionRequireApproval, Severity: "medium",
		Approval: &ApprovalSpec{Approvers: []Approver{{Type: "user", ID: "0192sre"}}}}
}

func TestCombinator(t *testing.T) {
	rule := func(id, expr, action string) Rule {
		return Rule{ID: id, Expression: expr, Action: Action(action), Severity: "medium"}
	}
	t.Run("deny overrides allow", func(t *testing.T) {
		e := mustEngine(t, []Pack{{Rules: []Rule{
			rule("a.allow", "wp.deployVisible()", "allow"),
			rule("b.deny", "wp.sbomPresent()", "deny"), // false: sbom absent
			rule("c.deny", "wp.publishCommitted()", "deny"),
		}, Mode: ModeHard}})
		res, err := e.Evaluate(goodInputs())
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || !equal(res.RuleIDs, []string{"c.deny"}) {
			t.Errorf("got %s %v", res.Decision, res.RuleIDs)
		}
	})
	t.Run("require-approval overrides allow", func(t *testing.T) {
		e := mustEngine(t, []Pack{{Rules: []Rule{
			rule("a.allow", "wp.deployVisible()", "allow"),
			reqRule("b.req", "wp.publishCommitted()"),
		}, Mode: ModeHard}})
		res, err := e.Evaluate(goodInputs())
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "require-approval" || !equal(res.RuleIDs, []string{"b.req"}) {
			t.Errorf("got %s %v", res.Decision, res.RuleIDs)
		}
	})
	t.Run("unevaluated rule is a deny naming it", func(t *testing.T) {
		e := mustEngine(t, []Pack{{Rules: []Rule{
			rule("a.allow", "wp.deployVisible()", "allow"),
			reqRule("b.req", "wp.quotaWithin('nope')"),
		}, Mode: ModeHard}})
		res, err := e.Evaluate(goodInputs())
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || !equal(res.RuleIDs, []string{"b.req"}) {
			t.Errorf("got %s %v", res.Decision, res.RuleIDs)
		}
	})
	t.Run("empty set default-denies", func(t *testing.T) {
		e := mustEngine(t, nil)
		res, err := e.Evaluate(goodInputs())
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || !equal(res.RuleIDs, []string{RuleDefaultDeny}) {
			t.Errorf("got %s %v", res.Decision, res.RuleIDs)
		}
	})
	t.Run("all rules false default-denies", func(t *testing.T) {
		e := mustEngine(t, []Pack{{Rules: []Rule{
			rule("a.allow", "wp.sbomPresent()", "allow"), // false
		}, Mode: ModeHard}})
		res, err := e.Evaluate(goodInputs())
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || !equal(res.RuleIDs, []string{RuleDefaultDeny}) {
			t.Errorf("got %s %v", res.Decision, res.RuleIDs)
		}
	})
}

func TestAuditMode(t *testing.T) {
	rule := func(id, expr, action string) Rule {
		return Rule{ID: id, Expression: expr, Action: Action(action), Severity: "medium"}
	}
	t.Run("audit deny records would_decision without gating", func(t *testing.T) {
		// The audit deny fires on the clean input (signature verified);
		// the hard decision stays allow, would_decision records the deny.
		e := mustEngine(t, []Pack{
			{Rules: []Rule{rule("hard.allow", "wp.deployVisible()", "allow")}, Mode: ModeHard},
			{Rules: []Rule{rule("audit.deny", "wp.signatureVerified()", "deny")}, Mode: ModeAudit},
		})
		res, err := e.Evaluate(goodInputs())
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "allow" {
			t.Errorf("hard decision = %s, want allow (audit must not gate)", res.Decision)
		}
		if res.WouldDecision != "deny" || !equal(res.WouldRuleIDs, []string{"audit.deny"}) {
			t.Errorf("would = %s %v", res.WouldDecision, res.WouldRuleIDs)
		}
	})
	t.Run("audit unevaluated would-deny", func(t *testing.T) {
		e := mustEngine(t, []Pack{
			{Rules: []Rule{rule("hard.allow", "wp.deployVisible()", "allow")}, Mode: ModeHard},
			{Rules: []Rule{reqRule("audit.req", "wp.quotaWithin('nope')")}, Mode: ModeAudit},
		})
		res, err := e.Evaluate(goodInputs())
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "allow" || res.WouldDecision != "deny" {
			t.Errorf("got %s / would %s", res.Decision, res.WouldDecision)
		}
	})
	t.Run("baseline deny short-circuits pack evaluation", func(t *testing.T) {
		e := mustEngine(t, []Pack{{Rules: []Rule{
			rule("hard.allow", "wp.deployVisible()", "allow"),
		}, Mode: ModeHard}})
		in := goodInputs()
		in.Identity.Mapped = false
		res, err := e.Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || !contains(res.RuleIDs, RuleIdentityMapped) {
			t.Errorf("got %s %v", res.Decision, res.RuleIDs)
		}
		if len(res.Unevaluated) != 0 {
			t.Errorf("pack rules should not have run: %+v", res.Unevaluated)
		}
	})
}

// OQ-studio-10: the sandbox class narrows the §5.2 combinator to the
// approval dimension — fired require-approval rules contribute an allow;
// denies, unevaluated rules, the default-deny backstop, and the baseline
// are untouched. A non-sandbox context behaves exactly as before.
func TestSandboxContext(t *testing.T) {
	rule := func(id, expr, action string) Rule {
		return Rule{ID: id, Expression: expr, Action: Action(action), Severity: "medium"}
	}
	t.Run("fired require-approval contributes an allow under sandbox", func(t *testing.T) {
		e := mustEngine(t, []Pack{{Rules: []Rule{
			rule("a.allow", "wp.deployVisible()", "allow"),
			reqRule("b.req", "wp.publishCommitted()"),
		}, Mode: ModeHard}})
		in := goodInputs()
		in.Sandbox = true
		res, err := e.Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "allow" || !contains(res.RuleIDs, "b.req") {
			t.Errorf("got %s %v, want allow naming the skipped approval rule", res.Decision, res.RuleIDs)
		}
		if res.Approval != nil {
			t.Errorf("no approval spec may be returned under sandbox: %+v", res.Approval)
		}
	})
	t.Run("only-approval match is an allow, not default-deny", func(t *testing.T) {
		e := mustEngine(t, []Pack{{Rules: []Rule{
			reqRule("b.req", "wp.publishCommitted()"),
		}, Mode: ModeHard}})
		in := goodInputs()
		in.Sandbox = true
		res, err := e.Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "allow" || !equal(res.RuleIDs, []string{"b.req"}) {
			t.Errorf("got %s %v", res.Decision, res.RuleIDs)
		}
	})
	t.Run("deny rules still gate under sandbox", func(t *testing.T) {
		e := mustEngine(t, []Pack{{Rules: []Rule{
			reqRule("a.req", "wp.publishCommitted()"),
			rule("b.deny", "wp.deployVisible()", "deny"),
		}, Mode: ModeHard}})
		in := goodInputs()
		in.Sandbox = true
		res, err := e.Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || !equal(res.RuleIDs, []string{"b.deny"}) {
			t.Errorf("got %s %v", res.Decision, res.RuleIDs)
		}
	})
	t.Run("unevaluated rules still deny under sandbox", func(t *testing.T) {
		e := mustEngine(t, []Pack{{Rules: []Rule{
			reqRule("a.req", "wp.quotaWithin('nope')"),
		}, Mode: ModeHard}})
		in := goodInputs()
		in.Sandbox = true
		res, err := e.Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || !equal(res.RuleIDs, []string{"a.req"}) {
			t.Errorf("got %s %v", res.Decision, res.RuleIDs)
		}
	})
	t.Run("default-deny backstop applies under sandbox", func(t *testing.T) {
		e := mustEngine(t, nil)
		in := goodInputs()
		in.Sandbox = true
		res, err := e.Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || !equal(res.RuleIDs, []string{RuleDefaultDeny}) {
			t.Errorf("got %s %v", res.Decision, res.RuleIDs)
		}
	})
	t.Run("baseline invariants decide before the sandbox skip", func(t *testing.T) {
		e := mustEngine(t, []Pack{{Rules: []Rule{
			reqRule("b.req", "wp.publishCommitted()"),
		}, Mode: ModeHard}})
		in := goodInputs()
		in.Sandbox = true
		in.Request.SpecDigest = "sha256:dead"
		res, err := e.Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "deny" || !contains(res.RuleIDs, RuleDigestPinned) {
			t.Errorf("got %s %v", res.Decision, res.RuleIDs)
		}
	})
	t.Run("non-sandbox context is unchanged", func(t *testing.T) {
		e := mustEngine(t, []Pack{{Rules: []Rule{
			rule("a.allow", "wp.deployVisible()", "allow"),
			reqRule("b.req", "wp.publishCommitted()"),
		}, Mode: ModeHard}})
		res, err := e.Evaluate(goodInputs())
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "require-approval" || !equal(res.RuleIDs, []string{"b.req"}) || res.Approval == nil {
			t.Errorf("got %s %v approval=%v", res.Decision, res.RuleIDs, res.Approval)
		}
	})
	t.Run("audit would_decision keeps the raw action under sandbox", func(t *testing.T) {
		e := mustEngine(t, []Pack{
			{Rules: []Rule{rule("hard.allow", "wp.deployVisible()", "allow")}, Mode: ModeHard},
			{Rules: []Rule{reqRule("audit.req", "wp.publishCommitted()")}, Mode: ModeAudit},
		})
		in := goodInputs()
		in.Sandbox = true
		res, err := e.Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "allow" {
			t.Errorf("hard decision = %s, want allow", res.Decision)
		}
		if res.WouldDecision != "require-approval" || !equal(res.WouldRuleIDs, []string{"audit.req"}) {
			t.Errorf("would = %s %v", res.WouldDecision, res.WouldRuleIDs)
		}
	})
}

func TestCompileErrors(t *testing.T) {
	t.Run("unknown built-in", func(t *testing.T) {
		if _, err := NewEngine([]Pack{{Rules: []Rule{{ID: "x.rule", Expression: "wp.frobnicate()", Action: ActionDeny}}, Mode: ModeHard}}); err == nil {
			t.Error("accepted unknown built-in")
		}
	})
	t.Run("undeclared function", func(t *testing.T) {
		if _, err := NewEngine([]Pack{{Rules: []Rule{{ID: "x.rule", Expression: "io.readFile('/etc/passwd')", Action: ActionDeny}}, Mode: ModeHard}}); err == nil {
			t.Error("accepted undeclared function")
		}
	})
	t.Run("oversized expression", func(t *testing.T) {
		expr := "wp.publishCommitted() && " + strings.Repeat("true && ", 600)
		if _, err := NewEngine([]Pack{{Rules: []Rule{{ID: "x.rule", Expression: expr, Action: ActionDeny}}, Mode: ModeHard}}); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Errorf("err = %v, want exceeds", err)
		}
	})
	t.Run("bad action", func(t *testing.T) {
		if _, err := NewEngine([]Pack{{Rules: []Rule{{ID: "x.rule", Expression: "true", Action: Action("maybe")}}, Mode: ModeHard}}); err == nil {
			t.Error("accepted bad action")
		}
	})
	t.Run("bad severity", func(t *testing.T) {
		if _, err := NewEngine([]Pack{{Rules: []Rule{{ID: "x.rule", Expression: "true", Action: ActionDeny, Severity: "mega"}}, Mode: ModeHard}}); err == nil {
			t.Error("accepted bad severity")
		}
	})
	t.Run("duplicate ID", func(t *testing.T) {
		_, err := NewEngine([]Pack{
			{Rules: []Rule{{ID: "x.rule", Expression: "true", Action: ActionDeny}}, Mode: ModeHard},
			{Rules: []Rule{{ID: "x.rule", Expression: "false", Action: ActionDeny}}, Mode: ModeHard},
		})
		if err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("undotted ID", func(t *testing.T) {
		if _, err := NewEngine([]Pack{{Rules: []Rule{{ID: "nodots", Expression: "true", Action: ActionDeny}}, Mode: ModeHard}}); err == nil {
			t.Error("accepted undotted ID")
		}
	})
	t.Run("bad mode", func(t *testing.T) {
		if _, err := NewEngine([]Pack{{Rules: []Rule{{ID: "x.rule", Expression: "true", Action: ActionDeny}}, Mode: "shadow"}}); err == nil {
			t.Error("accepted bad mode")
		}
	})
}

func TestPolicySetHash(t *testing.T) {
	mk := func(expr string) []Pack {
		return []Pack{{Rules: []Rule{{ID: "x.rule", Expression: expr, Action: ActionDeny, Severity: "high"}}, Mode: ModeHard}}
	}
	a, err := NewEngine(mk("wp.publishCommitted()"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewEngine(mk("wp.publishCommitted()"))
	if err != nil {
		t.Fatal(err)
	}
	if a.PolicySetHash() != b.PolicySetHash() {
		t.Error("identical sets hash differently")
	}
	c, err := NewEngine(mk("wp.deployVisible()"))
	if err != nil {
		t.Fatal(err)
	}
	if a.PolicySetHash() == c.PolicySetHash() {
		t.Error("different expressions hash identically")
	}
	// Mode is part of the pin: flipping audit<->hard changes the hash.
	d, err := NewEngine([]Pack{{Rules: []Rule{{ID: "x.rule", Expression: "wp.publishCommitted()", Action: ActionDeny, Severity: "high"}}, Mode: ModeAudit}})
	if err != nil {
		t.Fatal(err)
	}
	if d.PolicySetHash() == a.PolicySetHash() {
		t.Error("mode change not reflected in hash")
	}
}

func mustEngine(t *testing.T, packs []Pack) *Engine {
	t.Helper()
	e, err := NewEngine(packs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return e
}

func contains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestDigestPinnedAnnotationKeys pins the platform bring-up fix: the
// canonical "annotations."-prefixed pin (what Core and the operator
// write) and the legacy bare key both satisfy digestPinned; neither
// present denies via the baseline.
func TestDigestPinnedAnnotationKeys(t *testing.T) {
	for _, tc := range []struct{ name, key string }{
		{"canonical key", "annotations.weftplane.io/digest"},
		{"legacy key", "weftplane.io/digest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := goodInputs()
			in.Request.Object = json.RawMessage(`{"metadata":{"annotations":{"` + tc.key + `":"` + testDigest + `"}}}`)
			res, err := onePack(t, "wp.digestPinned()", "allow").Evaluate(in)
			if err != nil {
				t.Fatal(err)
			}
			var rules []string
			for _, d := range res.Baseline {
				rules = append(rules, d.RuleID)
			}
			if res.Decision != "allow" || len(res.Baseline) != 0 {
				t.Errorf("%s: %s %+v", tc.name, res.Decision, rules)
			}
		})
	}

	in := goodInputs()
	in.Request.Object = json.RawMessage(`{"metadata":{"annotations":{}}}`)
	res, err := onePack(t, "wp.digestPinned()", "allow").Evaluate(in)
	if err != nil {
		t.Fatal(err)
	}
	var rules []string
	for _, d := range res.Baseline {
		rules = append(rules, d.RuleID)
	}
	if res.Decision == "allow" || !contains(rules, RuleDigestPinned) {
		t.Errorf("unpinned CR must deny via digest-pinned: %s %+v", res.Decision, rules)
	}

	// A present-but-mismatched pin (valid sha256, wrong value) denies —
	// mere key presence must never satisfy the rule.
	in = goodInputs()
	in.Request.Object = json.RawMessage(`{"metadata":{"annotations":{"annotations.weftplane.io/digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}}`)
	res, err = onePack(t, "wp.digestPinned()", "allow").Evaluate(in)
	if err != nil {
		t.Fatal(err)
	}
	rules = rules[:0]
	for _, d := range res.Baseline {
		rules = append(rules, d.RuleID)
	}
	if res.Decision == "allow" || !contains(rules, RuleDigestPinned) {
		t.Errorf("mismatched pin must deny via digest-pinned: %s %+v", res.Decision, rules)
	}

	// Both keys present with only the legacy one matching admits —
	// any-key semantics, not canonical-only.
	in = goodInputs()
	in.Request.Object = json.RawMessage(`{"metadata":{"annotations":{"annotations.weftplane.io/digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","weftplane.io/digest":"` + testDigest + `"}}}`)
	res, err = onePack(t, "wp.digestPinned()", "allow").Evaluate(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "allow" || len(res.Baseline) != 0 {
		t.Errorf("legacy key among present pins must admit: %s %+v", res.Decision, res.Baseline)
	}
}

// TestDigestlessDefinitionExemption pins the sanctioned pinless-inline
// AgentDefinition exemption: no spec digest and no pin skips the digest
// and registry-view checks; a present pin still gates.
func TestDigestlessDefinitionExemption(t *testing.T) {
	t.Run("pinless inline admits with empty baseline", func(t *testing.T) {
		in := goodInputs()
		in.Request.Kind = "AgentDefinition"
		in.Request.SpecDigest = ""
		in.Request.Object = json.RawMessage(`{"spec":{"instructions":{"inline":"demo"}}}`)
		res, err := onePack(t, "true", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "allow" || len(res.Baseline) != 0 {
			t.Fatalf("pinless inline definition must pass the baseline: %s %+v", res.Decision, res.Baseline)
		}
	})

	t.Run("present garbage pin denies", func(t *testing.T) {
		in := goodInputs()
		in.Request.Kind = "AgentDefinition"
		in.Request.SpecDigest = ""
		in.Request.Object = json.RawMessage(`{"metadata":{"annotations":{"annotations.weftplane.io/digest":"sha256:deadbeef"}},"spec":{"instructions":{"inline":"demo"}}}`)
		res, err := onePack(t, "true", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		var rules []string
		for _, d := range res.Baseline {
			rules = append(rules, d.RuleID)
		}
		if res.Decision == "allow" || !contains(rules, RuleDigestPinned) {
			t.Errorf("definition with a present pin must gate: %s %+v", res.Decision, rules)
		}
	})

	t.Run("artifactRef digest still pins", func(t *testing.T) {
		in := goodInputs()
		in.Request.Kind = "AgentDefinition"
		in.Request.Object = json.RawMessage(`{"metadata":{"annotations":{"annotations.weftplane.io/digest":"` + testDigest + `"}},"spec":{"instructions":{"artifactRef":{"repository":"ghcr.io/acme/hello-sre","digest":"` + testDigest + `"}}}}`)
		res, err := onePack(t, "true", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "allow" || len(res.Baseline) != 0 {
			t.Fatalf("artifactRef definition with matching pin must pass: %s %+v", res.Decision, res.Baseline)
		}
	})

	t.Run("non-empty spec digest without pin denies", func(t *testing.T) {
		in := goodInputs()
		in.Request.Kind = "AgentDefinition"
		in.Request.SpecDigest = testDigest
		in.Request.Object = json.RawMessage(`{"spec":{"instructions":{"inline":"demo"}}}`)
		res, err := onePack(t, "true", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		var rules []string
		for _, d := range res.Baseline {
			rules = append(rules, d.RuleID)
		}
		if res.Decision == "allow" || !contains(rules, RuleDigestPinned) {
			t.Errorf("definition with a spec digest but no pin must gate: %s %+v", res.Decision, rules)
		}
	})
}

// TestDigestlessMCPArtifactExemption pins the remote/stdio MCPArtifact
// mirror of the pinless-inline exemption: no spec digest and no pin skips
// the digest and registry-view checks even with an unresolvable (zero)
// Registry view; a present pin still gates; identity and quota always run.
func TestDigestlessMCPArtifactExemption(t *testing.T) {
	// remoteObject/stdioObject carry no digest anywhere — the image
	// source's digest is CRD-required, so specDigest=="" on an
	// MCPArtifact can only be a remote/stdio reference.
	remoteObject := `{"spec":{"source":{"remote":{"url":"https://mcp.example.com/sse"}},"transport":"sse"}}`
	stdioObject := `{"spec":{"source":{"stdio":{"command":["npx","-y","demo-mcp"]}},"transport":"stdio"}}`

	t.Run("pinless remote and stdio admit on a zero Registry view", func(t *testing.T) {
		for name, obj := range map[string]string{"remote": remoteObject, "stdio": stdioObject} {
			in := goodInputs()
			in.Request.Kind = "MCPArtifact"
			in.Request.SpecDigest = ""
			in.Request.Object = json.RawMessage(obj)
			in.Artifact = Artifact{} // nothing to resolve — the checks must skip, not fail-closed
			in.VerifyResult = verify.Result{}
			res, err := onePack(t, "true", "allow").Evaluate(in)
			if err != nil {
				t.Fatal(err)
			}
			if res.Decision != "allow" || len(res.Baseline) != 0 {
				t.Fatalf("pinless %s MCPArtifact must pass the baseline: %s %+v", name, res.Decision, res.Baseline)
			}
		}
	})

	t.Run("present pin denies", func(t *testing.T) {
		in := goodInputs()
		in.Request.Kind = "MCPArtifact"
		in.Request.SpecDigest = ""
		in.Request.Object = json.RawMessage(`{"metadata":{"annotations":{"annotations.weftplane.io/digest":"sha256:deadbeef"}},"spec":{"source":{"remote":{"url":"https://mcp.example.com/sse"}}}}`)
		res, err := onePack(t, "true", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		var rules []string
		for _, d := range res.Baseline {
			rules = append(rules, d.RuleID)
		}
		if res.Decision == "allow" || !contains(rules, RuleDigestPinned) {
			t.Errorf("remote MCPArtifact with a present pin must gate: %s %+v", res.Decision, rules)
		}
	})

	t.Run("image-source digest still pins", func(t *testing.T) {
		in := goodInputs()
		in.Request.Kind = "MCPArtifact"
		in.Request.Object = json.RawMessage(`{"metadata":{"annotations":{"annotations.weftplane.io/digest":"` + testDigest + `"}},"spec":{"source":{"image":{"repository":"ghcr.io/acme/demo-mcp","digest":"` + testDigest + `"}}}}`)
		res, err := onePack(t, "true", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision != "allow" || len(res.Baseline) != 0 {
			t.Fatalf("image-source MCPArtifact with matching pin must pass: %s %+v", res.Decision, res.Baseline)
		}
	})

	t.Run("non-empty spec digest without pin denies", func(t *testing.T) {
		in := goodInputs()
		in.Request.Kind = "MCPArtifact"
		in.Request.SpecDigest = testDigest
		in.Request.Object = json.RawMessage(remoteObject)
		res, err := onePack(t, "true", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		var rules []string
		for _, d := range res.Baseline {
			rules = append(rules, d.RuleID)
		}
		if res.Decision == "allow" || !contains(rules, RuleDigestPinned) {
			t.Errorf("MCPArtifact with a spec digest but no pin must gate: %s %+v", res.Decision, rules)
		}
	})

	t.Run("identity and quota still run for exempt MCPArtifacts", func(t *testing.T) {
		in := goodInputs()
		in.Request.Kind = "MCPArtifact"
		in.Request.SpecDigest = ""
		in.Request.Object = json.RawMessage(remoteObject)
		in.Artifact = Artifact{}
		in.Identity.Mapped = false
		res, err := onePack(t, "true", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		var rules []string
		for _, d := range res.Baseline {
			rules = append(rules, d.RuleID)
		}
		if res.Decision == "allow" || !contains(rules, RuleIdentityMapped) || contains(rules, RuleDigestPinned) {
			t.Errorf("exempt MCPArtifact must still enforce identity: %s %+v", res.Decision, rules)
		}

		in2 := goodInputs()
		in2.Request.Kind = "MCPArtifact"
		in2.Request.SpecDigest = ""
		in2.Request.Object = json.RawMessage(remoteObject)
		in2.Artifact = Artifact{}
		in2.Quota = Quota{Kind: "mcpartifacts", Max: 5, Used: 5, StaleSeconds: 12}
		res2, err := onePack(t, "true", "allow").Evaluate(in2)
		if err != nil {
			t.Fatal(err)
		}
		var rules2 []string
		for _, d := range res2.Baseline {
			rules2 = append(rules2, d.RuleID)
		}
		if res2.Decision == "allow" || !contains(rules2, RuleQuotaWithin) {
			t.Errorf("exempt MCPArtifact must still enforce quota: %s %+v", res2.Decision, rules2)
		}
	})

	t.Run("kind clause discriminates — digestless non-exempt kind denies", func(t *testing.T) {
		in := goodInputs()
		in.Request.Kind = "AgentRelease"
		in.Request.SpecDigest = ""
		in.Request.Object = json.RawMessage(`{}`)
		in.Artifact = Artifact{}
		res, err := onePack(t, "true", "allow").Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		var rules []string
		for _, d := range res.Baseline {
			rules = append(rules, d.RuleID)
		}
		if res.Decision == "allow" || !contains(rules, RuleDigestPinned) {
			t.Errorf("digestless non-exempt kind must gate: %s %+v", res.Decision, rules)
		}
	})
}

// TestQuotaStructuralGuard pins the quota structural guard: an empty quota Kind
// is broken evaluation and denies (structural, not policy), while the
// unbounded pass for a kind without a configured dimension carries a
// truthful non-empty Kind and passes.
func TestQuotaStructuralGuard(t *testing.T) {
	in := goodInputs()
	in.Quota = Quota{Kind: "", Max: 1 << 62}
	res, err := onePack(t, "true", "allow").Evaluate(in)
	if err != nil {
		t.Fatal(err)
	}
	var rules []string
	for _, d := range res.Baseline {
		rules = append(rules, d.RuleID)
	}
	if res.Decision == "allow" || !contains(rules, RuleQuotaWithin) {
		t.Errorf("empty quota Kind must deny structurally: %s %+v", res.Decision, rules)
	}

	in = goodInputs()
	in.Request.Kind = "AgentDefinition"
	in.Quota = Quota{Kind: "AgentDefinition", Max: 1 << 62}
	res, err = onePack(t, "true", "allow").Evaluate(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "allow" || len(res.Baseline) != 0 {
		t.Errorf("unbounded pass with truthful Kind must pass: %s %+v", res.Decision, res.Baseline)
	}
}
