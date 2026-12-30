package policy

import (
	"strings"
	"testing"
)

func TestRuleTypeValidation(t *testing.T) {
	cases := []struct {
		name    string
		typ     string
		wantErr string
	}{
		{name: "empty defaults to cel", typ: ""},
		{name: "explicit cel", typ: "cel"},
		{name: "rego rejected as deferred", typ: "rego", wantErr: "deferred"},
		{name: "unknown type rejected", typ: "wasm", wantErr: "only \"cel\" is supported"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewEngine([]Pack{{Name: "p", Mode: ModeHard, Rules: []Rule{
				{ID: "gate.test.rule", Type: tc.typ, Expression: "true", Action: ActionAllow, Severity: "low"},
			}}})
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestRuleSeverityValidationAndHash(t *testing.T) {
	for _, sev := range []string{"info", "low", "medium", "high", "critical"} {
		if _, err := NewEngine([]Pack{{Name: "p", Mode: ModeHard, Rules: []Rule{
			{ID: "gate.test.rule", Expression: "true", Action: ActionAllow, Severity: sev},
		}}}); err != nil {
			t.Errorf("severity %q rejected: %v", sev, err)
		}
	}
	if _, err := NewEngine([]Pack{{Name: "p", Mode: ModeHard, Rules: []Rule{
		{ID: "gate.test.rule", Expression: "true", Action: ActionAllow, Severity: "bogus"},
	}}}); err == nil || !strings.Contains(err.Error(), "severity") {
		t.Fatalf("invalid severity error = %v", err)
	}

	// Default severity is medium and participates in the set hash; changing
	// severity must change the active set pin.
	defaulted, err := NewEngine([]Pack{{Name: "p", Mode: ModeHard, Rules: []Rule{
		{ID: "gate.test.rule", Expression: "true", Action: ActionAllow},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	explicitMedium, err := NewEngine([]Pack{{Name: "p", Mode: ModeHard, Rules: []Rule{
		{ID: "gate.test.rule", Expression: "true", Action: ActionAllow, Severity: "medium"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	high, err := NewEngine([]Pack{{Name: "p", Mode: ModeHard, Rules: []Rule{
		{ID: "gate.test.rule", Expression: "true", Action: ActionAllow, Severity: "high"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if defaulted.PolicySetHash() != explicitMedium.PolicySetHash() {
		t.Error("default medium and explicit medium must hash identically")
	}
	if high.PolicySetHash() == defaulted.PolicySetHash() {
		t.Error("severity change must change the policy set hash")
	}
}
