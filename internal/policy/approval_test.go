package policy

import (
	"strings"
	"testing"
)

func TestRequireApprovalRuleNeedsSpec(t *testing.T) {
	packs := []Pack{{Rules: []Rule{{
		ID: "r.req", Expression: "wp.publishCommitted()", Action: ActionRequireApproval, Severity: "high",
	}}, Mode: ModeHard}}
	if _, err := NewEngine(packs); err == nil || !strings.Contains(err.Error(), "approval spec") {
		t.Fatalf("spec-less require-approval must be a compile error naming it, got %v", err)
	}
}

func TestApprovalSpecValidation(t *testing.T) {
	t.Run("defaults apply", func(t *testing.T) {
		spec := &ApprovalSpec{Approvers: []Approver{{Type: "user", ID: "0192sre"}}}
		if err := spec.validate(); err != nil {
			t.Fatal(err)
		}
		if spec.ApprovalsRequired != 1 {
			t.Fatalf("want quorum default 1, got %d", spec.ApprovalsRequired)
		}
		if d, _ := spec.ExpiryDuration(); d != DefaultApprovalExpiry {
			t.Fatalf("want default expiry 24h, got %s", d)
		}
	})
	t.Run("unsatisfiable quorum is a compile error", func(t *testing.T) {
		spec := &ApprovalSpec{Approvers: []Approver{{Type: "user", ID: "a"}, {Type: "user", ID: "b"}}, ApprovalsRequired: 3}
		if err := spec.validate(); err == nil || !strings.Contains(err.Error(), "quorum could never be met") {
			t.Fatalf("want unsatisfiable-quorum error, got %v", err)
		}
	})
	t.Run("expiry is bounded 1h-7d", func(t *testing.T) {
		for _, bad := range []string{"30m", "2160h", "nonsense"} {
			spec := &ApprovalSpec{Approvers: []Approver{{Type: "user", ID: "a"}}, Expiry: bad}
			if _, err := spec.ExpiryDuration(); err == nil {
				t.Fatalf("expiry %q must refuse, got nil", bad)
			}
		}
		spec := &ApprovalSpec{Approvers: []Approver{{Type: "user", ID: "a"}}, Expiry: "168h"}
		if d, err := spec.ExpiryDuration(); err != nil || d != MaxApprovalExpiry {
			t.Fatalf("168h must be the accepted maximum, got %s err %v", d, err)
		}
	})
	t.Run("bad approver type refuses", func(t *testing.T) {
		spec := &ApprovalSpec{Approvers: []Approver{{Type: "robot", ID: "x"}}}
		if err := spec.validate(); err == nil || !strings.Contains(err.Error(), "approver type") {
			t.Fatalf("want approver-type error, got %v", err)
		}
	})
	// v0.x: a group ref compiles a rule no one can satisfy
	// (Core IAM group expansion is not served in v0.x) — reject at pack
	// compile with the reason, never silently refuse at decide.
	t.Run("group approver refs are a v0.x compile error", func(t *testing.T) {
		spec := &ApprovalSpec{Approvers: []Approver{{Type: "group", ID: "team-sre"}}}
		err := spec.validate()
		if err == nil || !strings.Contains(err.Error(), "user refs only") {
			t.Fatalf("want v0.x user-refs-only compile error, got %v", err)
		}
	})
}

func TestSetHashChangesWithApprovalSpec(t *testing.T) {
	base := []Pack{{Rules: []Rule{reqRule("r.req", "wp.publishCommitted()")}, Mode: ModeHard}}
	h1 := mustHash(t, base)
	base[0].Rules[0].Approval.Expiry = "2h"
	h2 := mustHash(t, base)
	if h1 == h2 {
		t.Fatal("a changed approval window must change the policy set hash")
	}
}

func TestRequireApprovalCarriesSpec(t *testing.T) {
	e := mustEngine(t, []Pack{{Rules: []Rule{
		reqRule("r.req", "wp.publishCommitted()"),
	}, Mode: ModeHard}})
	res, err := e.Evaluate(goodInputs())
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "require-approval" {
		t.Fatalf("want require-approval, got %s", res.Decision)
	}
	if res.Approval == nil || len(res.Approval.Approvers) != 1 || res.Approval.Approvers[0].ID != "0192sre" {
		t.Fatalf("verdict must carry the deciding rule's window, got %+v", res.Approval)
	}
}

func mustHash(t *testing.T, packs []Pack) string {
	t.Helper()
	e, err := NewEngine(packs)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	return e.PolicySetHash()
}
