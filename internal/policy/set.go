package policy

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"

	"cel.dev/cel-go/cel"

	"github.com/weftplane/weftplane-gate/internal/audit"
)

// Max expression length (§7.3): 4 KiB.
const MaxExpressionBytes = 4096

// Action is the rule outcome vocabulary (§5.2).
type Action string

const (
	ActionAllow           Action = "allow"
	ActionDeny            Action = "deny"
	ActionRequireApproval Action = "require-approval"
)

// Mode is the pack enforcement mode (§5.2): hard gates admission; audit
// records would_decision only.
type Mode string

const (
	ModeHard  Mode = "hard"
	ModeAudit Mode = "audit"
)

var severities = map[string]bool{
	"info": true, "low": true, "medium": true, "high": true, "critical": true,
}

// Rule is one policy rule (§5.2). IDs are globally unique, reverse-DNS
// dotted (e.g. gate.signing.require-cosign). require-approval rules must
// carry an Approval spec (compile error otherwise). Type defaults to "cel";
// Rego bundles are deferred (§11) and are refused explicitly at compile.
type Rule struct {
	ID         string        `json:"id"`
	Type       string        `json:"type,omitempty"`
	Expression string        `json:"expression"`
	Action     Action        `json:"action"`
	Severity   string        `json:"severity"`
	Message    string        `json:"message"`
	Approval   *ApprovalSpec `json:"approval,omitempty"`
}

// Pack is one AgentPolicy's compiled contribution: its name (the CR name,
// for policy_ids in decision rows), rules, and the pack's enforcement mode.
type Pack struct {
	Name  string
	Rules []Rule
	Mode  Mode
}

type compiledRule struct {
	rule Rule
	pack string
	prg  cel.Program
}

// Set is an activated policy set: rules compiled once against the lite
// built-in environment, with per-request state bound at evaluation time.
type Set struct {
	hard  []compiledRule
	audit []compiledRule
	owner map[string]string // rule ID -> pack name
	hash  string
}

// PolicyIDs maps deciding rule IDs to their owning packs (§4.1 policy_ids).
func (s *Set) PolicyIDs(ruleIDs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range ruleIDs {
		pack, ok := s.owner[id]
		if !ok || seen[pack] {
			continue
		}
		seen[pack] = true
		out = append(out, pack)
	}
	sort.Strings(out)
	return out
}

// PolicySetHash returns the sha256 pin of the active rule set (§4.1
// policy_set_hash), recorded into every decision row as post-hoc proof of
// the live rules (§7.3 policy bypass).
func (s *Set) PolicySetHash() string { return s.hash }

// CompilePacks validates and compiles every rule of every pack. Unknown
// built-ins, oversized expressions, bad enums, or duplicate IDs are compile
// errors naming the rule (§5.3: never silently false).
func CompilePacks(env *cel.Env, packs []Pack) (*Set, error) {
	s := &Set{}
	seen := map[string]bool{}
	for _, pack := range packs {
		if pack.Mode != ModeHard && pack.Mode != ModeAudit {
			return nil, fmt.Errorf("pack enforcement mode %q invalid", pack.Mode)
		}
		for _, r := range pack.Rules {
			if r.Severity == "" {
				r.Severity = "medium"
			}
			if err := validateRule(r); err != nil {
				return nil, err
			}
			if seen[r.ID] {
				return nil, fmt.Errorf("rule %q: duplicate rule ID", r.ID)
			}
			seen[r.ID] = true
			ast, issues := env.Compile(r.Expression)
			if issues != nil && issues.Err() != nil {
				return nil, fmt.Errorf("rule %q: %w", r.ID, issues.Err())
			}
			prg, err := env.Program(ast, cel.CostLimit(MaxRuleCost))
			if err != nil {
				return nil, fmt.Errorf("rule %q: %w", r.ID, err)
			}
			if s.owner == nil {
				s.owner = map[string]string{}
			}
			s.owner[r.ID] = pack.Name
			cr := compiledRule{rule: r, pack: pack.Name, prg: prg}
			if pack.Mode == ModeAudit {
				s.audit = append(s.audit, cr)
			} else {
				s.hard = append(s.hard, cr)
			}
		}
	}
	sort.Slice(s.hard, func(i, j int) bool { return s.hard[i].rule.ID < s.hard[j].rule.ID })
	sort.Slice(s.audit, func(i, j int) bool { return s.audit[i].rule.ID < s.audit[j].rule.ID })
	s.hash = setHash(packs)
	return s, nil
}

func validateRule(r Rule) error {
	if r.ID == "" || !strings.Contains(r.ID, ".") {
		return fmt.Errorf("rule ID %q: must be non-empty reverse-DNS dotted", r.ID)
	}
	switch r.Type {
	case "", "cel":
	case "rego":
		return fmt.Errorf("rule %q: rule type \"rego\" is not supported by this build: Rego bundle evaluation is deferred (design-gate §11); only CEL expressions are evaluated", r.ID)
	default:
		return fmt.Errorf("rule %q: rule type %q invalid (only \"cel\" is supported)", r.ID, r.Type)
	}
	if len(r.Expression) > MaxExpressionBytes {
		return fmt.Errorf("rule %q: expression %d bytes exceeds %d", r.ID, len(r.Expression), MaxExpressionBytes)
	}
	switch r.Action {
	case ActionAllow, ActionDeny, ActionRequireApproval:
	default:
		return fmt.Errorf("rule %q: action %q invalid", r.ID, r.Action)
	}
	// §5.6: a require-approval rule IS an approval window — an unbound
	// verdict would pause a deploy nobody could ever unblock.
	if r.Action == ActionRequireApproval {
		if err := r.Approval.validate(); err != nil {
			return fmt.Errorf("rule %q: %w", r.ID, err)
		}
	}
	if r.Severity == "" {
		r.Severity = "medium"
	}
	if !severities[r.Severity] {
		return fmt.Errorf("rule %q: severity %q invalid", r.ID, r.Severity)
	}
	return nil
}

// setHash pins the live rule set (sorted, canonicalized, sha256) plus the
// built-in set version — a changed vocabulary or rule body changes the hash.
func setHash(packs []Pack) string {
	type rulePin struct {
		BuiltinSet string        `json:"builtinSet"`
		ID         string        `json:"id"`
		Expression string        `json:"expression"`
		Action     string        `json:"action"`
		Severity   string        `json:"severity"`
		Mode       string        `json:"mode"`
		Approval   *ApprovalSpec `json:"approval,omitempty"`
	}
	var pins []rulePin
	for _, pack := range packs {
		for _, r := range pack.Rules {
			sev := r.Severity
			if sev == "" {
				sev = "medium"
			}
			pins = append(pins, rulePin{
				BuiltinSet: BuiltinSetVersion,
				ID:         r.ID,
				Expression: r.Expression,
				Action:     string(r.Action),
				Severity:   sev,
				Mode:       string(pack.Mode),
				Approval:   r.Approval,
			})
		}
	}
	sort.Slice(pins, func(i, j int) bool { return pins[i].ID < pins[j].ID })
	// Canonicalize speaks generic JSON types only.
	generic := make([]any, 0, len(pins))
	for _, p := range pins {
		generic = append(generic, map[string]any{
			"builtinSet": p.BuiltinSet,
			"id":         p.ID,
			"expression": p.Expression,
			"action":     p.Action,
			"severity":   p.Severity,
			"mode":       p.Mode,
			"approval":   approvalGeneric(p.Approval),
		})
	}
	canonical, err := audit.Canonicalize(generic)
	if err != nil {
		// The pin holds only strings; canonicalization cannot fail here.
		panic("policy: rule-set canonicalization failed: " + err.Error())
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + fmt.Sprintf("%x", sum)
}
