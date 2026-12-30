package policy

import (
	"errors"
	"fmt"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/functions"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"

	"github.com/weftplane/weftplane-gate/internal/audit"
)

// Per-rule evaluation timeout (§5.4: 100 ms; overrun => unevaluated => deny).
const RuleTimeout = 100 * time.Millisecond

// ErrRuleTimeout marks an evaluation that missed its budget.
var ErrRuleTimeout = errors.New("rule evaluation exceeded 100ms budget")

// Unevaluated names a rule that could not produce a decision and why
// (every deny names the failing or unevaluated rules).
type Unevaluated struct {
	RuleID   string `json:"ruleId"`
	Cause    string `json:"cause"`
	Severity string `json:"severity"`
}

// Result is the combined outcome (§5.2 combinator): the hard decision plus,
// when audit-mode rules exist, what the decision would have been. Severity
// is the maximum among the deciding rules (§5.5 decision row). On a
// require-approval decision, Approval is the deciding rule's window (§5.6).
type Result struct {
	Decision      string           `json:"decision"`
	RuleIDs       []string         `json:"ruleIds"`
	Severity      string           `json:"severity"`
	WouldDecision string           `json:"wouldDecision,omitempty"`
	WouldRuleIDs  []string         `json:"wouldRuleIds,omitempty"`
	Unevaluated   []Unevaluated    `json:"unevaluated,omitempty"`
	Baseline      []BaselineDenial `json:"baseline,omitempty"`
	PolicySetHash string           `json:"policySetHash"`
	Approval      *ApprovalSpec    `json:"approval,omitempty"`
}

// Engine evaluates the baseline then the active rule set (§5.2, §6.2).
type Engine struct {
	env *cel.Env
	set *Set
}

// NewEngine compiles the packs into an engine over the lite built-in set.
func NewEngine(packs []Pack) (*Engine, error) {
	env, err := NewEnv()
	if err != nil {
		return nil, err
	}
	set, err := CompilePacks(env, packs)
	if err != nil {
		return nil, err
	}
	return &Engine{env: env, set: set}, nil
}

// PolicySetHash pins the active rule set for decision records.
func (e *Engine) PolicySetHash() string { return e.set.PolicySetHash() }

// PolicyIDs maps deciding rule IDs to their owning packs (§4.1 policy_ids).
func (e *Engine) PolicyIDs(ruleIDs []string) []string { return e.set.PolicyIDs(ruleIDs) }

// Evaluate runs baseline invariants, then hard and audit rules under the
// §5.2 combinator (deny > require-approval > allow > default-deny). Errors
// returned here are context-assembly failures (bad request JSON), not
// policy outcomes — the admission layer turns them into fail-closed denies.
func (e *Engine) Evaluate(in *Inputs) (*Result, error) {
	res := &Result{PolicySetHash: e.set.PolicySetHash()}

	// Baseline first (§5.2): a baseline denial decides; pack evaluation
	// is skipped (the decision record names the baseline causes). Baseline
	// is the safety floor and reports critical severity. Publish pre-checks
	// (§6.2) evaluate publish-point packs against an artifact that does not
	// yet exist, so the admission baseline invariants do not apply there;
	// the default-deny backstop still stands.
	if in.EvalPoint != audit.EvalPublish {
		if denials := EvaluateBaseline(in); len(denials) > 0 {
			res.Decision = audit.DecisionDeny
			res.Severity = "critical"
			res.Baseline = denials
			for _, d := range denials {
				res.RuleIDs = append(res.RuleIDs, d.RuleID)
			}
			return res, nil
		}
	}

	vars, err := in.vars()
	if err != nil {
		return nil, err
	}
	funcs := in.funcs()

	// Hard rules gate admission (§5.2). The sandbox class (OQ-studio-10)
	// rides the combinator: it skips only the approval injection.
	hardFired, hardUneval := e.evalRules(e.set.hard, vars, funcs)
	res.Unevaluated = append(res.Unevaluated, hardUneval...)
	res.Decision, res.RuleIDs, res.Severity, res.Approval = combine(hardFired, hardUneval, in.Sandbox)

	// Audit-mode rules contribute would_decision only (§5.2); they never
	// gate admission. The would-combinator sees no sandbox class — it
	// reports the pack's raw action, so a sandbox row keeps the
	// require-approval would_decision that names the production delta.
	if len(e.set.audit) > 0 {
		auditFired, auditUneval := e.evalRules(e.set.audit, vars, funcs)
		res.WouldDecision, res.WouldRuleIDs, _, _ = combine(auditFired, auditUneval, false)
	}

	return res, nil
}

type fired struct {
	ruleID   string
	action   Action
	severity string
	approval *ApprovalSpec
}

// evalRules evaluates each rule under its timeout; fired rules and
// unevaluated rules are collected for the combinator.
func (e *Engine) evalRules(rules []compiledRule, vars map[string]any, funcs map[string]functions.LateBoundOp) ([]fired, []Unevaluated) {
	var firedRules []fired
	var unevaluated []Unevaluated
	for _, cr := range rules {
		v, err := evalWithTimeout(cr.prg, vars, funcs)
		if err != nil {
			unevaluated = append(unevaluated, Unevaluated{RuleID: cr.rule.ID, Cause: err.Error(), Severity: cr.rule.Severity})
			continue
		}
		if v == types.True {
			firedRules = append(firedRules, fired{ruleID: cr.rule.ID, action: cr.rule.Action, severity: cr.rule.Severity, approval: cr.rule.Approval})
		}
	}
	return firedRules, unevaluated
}

// combine applies the §5.2 precedence: deny > require-approval > allow >
// default-deny. Unevaluated rules are denies that name themselves.
// The returned severity is the maximum among deciding rules (default-deny
// is the platform backstop and reports critical). On require-approval the
// returned spec is the deciding rule's approval window — rules are sorted
// by ID, so the first fired require-approval rule wins deterministically.
//
// sandbox (OQ-studio-10) narrows the combinator by exactly one dimension:
// a fired require-approval rule under a sandbox context contributes an
// allow — the approval workflow is skipped, no requirement is injected —
// while denies, unevaluated rules, and the default-deny backstop apply
// unchanged. Approval specs are never returned for a sandbox context.
func combine(firedRules []fired, unevaluated []Unevaluated, sandbox bool) (string, []string, string, *ApprovalSpec) {
	var denyIDs, reqIDs, allowIDs []string
	var denySev, reqSev, allowSev string
	var reqSpec *ApprovalSpec
	for _, f := range firedRules {
		switch f.action {
		case ActionDeny:
			denyIDs = append(denyIDs, f.ruleID)
			denySev = maxSeverity(denySev, f.severity)
		case ActionRequireApproval:
			if sandbox {
				allowIDs = append(allowIDs, f.ruleID)
				allowSev = maxSeverity(allowSev, f.severity)
				continue
			}
			reqIDs = append(reqIDs, f.ruleID)
			reqSev = maxSeverity(reqSev, f.severity)
			if reqSpec == nil && f.approval != nil {
				reqSpec = f.approval
			}
		case ActionAllow:
			allowIDs = append(allowIDs, f.ruleID)
			allowSev = maxSeverity(allowSev, f.severity)
		}
	}
	for _, u := range unevaluated {
		denyIDs = append(denyIDs, u.RuleID)
		denySev = maxSeverity(denySev, u.Severity)
	}

	if len(denyIDs) > 0 {
		return audit.DecisionDeny, denyIDs, denySev, nil
	}
	if len(reqIDs) > 0 {
		return audit.DecisionRequireApproval, reqIDs, reqSev, reqSpec
	}
	if len(allowIDs) > 0 {
		return audit.DecisionAllow, allowIDs, allowSev, nil
	}
	// No matching policy for the mutating action => deny
	// (gate.baseline.default-deny as the backstop).
	return audit.DecisionDeny, []string{RuleDefaultDeny}, "critical", nil
}

var severityRank = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

func maxSeverity(a, b string) string {
	if severityRank[b] > severityRank[a] {
		return b
	}
	return a
}

// evalWithTimeout runs one program evaluation, abandoning the goroutine
// (bounded by the cost limit) if the wall-clock budget is missed.
func evalWithTimeout(prg cel.Program, vars map[string]any, funcs map[string]functions.LateBoundOp) (ref.Val, error) {
	type outcome struct {
		val ref.Val
		err error
	}
	act, err := cel.FunctionVars(vars, funcs)
	if err != nil {
		return nil, err
	}
	ch := make(chan outcome, 1)
	go func() {
		v, _, err := prg.Eval(act)
		ch <- outcome{v, err}
	}()
	select {
	case o := <-ch:
		if o.err != nil {
			return nil, o.err
		}
		if _, ok := o.val.(types.Bool); !ok {
			return nil, fmt.Errorf("rule must evaluate to bool, got %s", o.val.Type())
		}
		return o.val, nil
	case <-time.After(RuleTimeout):
		return nil, ErrRuleTimeout
	}
}
