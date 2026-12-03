package runtimepolicy

import (
	"encoding/json"
	"strings"
	"testing"
)

var goldenInput = CompileInput{
	SubjectKind:   "AgentRelease",
	Namespace:     "ai-agents",
	Name:          "hello-sre",
	ArtifactPin:   "sha256:" + strings.Repeat("ab", 32),
	PolicySetHash: "sha256:" + strings.Repeat("cd", 32),
	DecisionID:    "0192abcdef",
}

// TestCompiledDenyAllSemantics is the load-bearing golden pin: it asserts
// the deny-all SEMANTICS of the compiled document field by field, not mere
// byte-stability — a future structured-source change (an allowlist gaining
// entries, a cap going non-zero, a candidate appearing) flips this pin
// loudly instead of silently permissive.
func TestCompiledDenyAllSemantics(t *testing.T) {
	doc, err := Compile(goldenInput)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatal(err)
	}
	if d["schema"] != Schema {
		t.Errorf("schema %v", d["schema"])
	}
	if d["releaseDigest"] != goldenInput.ArtifactPin {
		t.Errorf("releaseDigest %v must be the CR-observed artifact pin", d["releaseDigest"])
	}
	if d["releaseRef"] != "ai-agents/hello-sre" {
		t.Errorf("releaseRef %v", d["releaseRef"])
	}
	routing, ok := d["routing"].(map[string]any)
	if !ok {
		t.Fatalf("routing missing: %v", d["routing"])
	}
	if routing["mode"] != "gateway" {
		t.Errorf("routing.mode %v", routing["mode"])
	}
	if _, has := routing["primary"]; has {
		t.Error("routing.primary must be absent — no candidate may route")
	}
	if _, has := routing["fallbacks"]; has {
		t.Error("routing.fallbacks must be absent")
	}
	constraints, ok := d["constraints"].(map[string]any)
	if !ok {
		t.Fatal("constraints missing")
	}
	if al, ok := constraints["modelAllowlist"].([]any); !ok || len(al) != 0 {
		t.Errorf("modelAllowlist must be an explicit empty array (deny, S2.9): %v", constraints["modelAllowlist"])
	}
	if _, has := constraints["dataResidency"]; has {
		t.Error("dataResidency must be absent (unconstrained — the model deny carries)")
	}
	budget, ok := d["budget"].(map[string]any)
	if !ok {
		t.Fatal("budget missing")
	}
	if budget["perRunMaxTokens"] != float64(0) {
		t.Errorf("perRunMaxTokens %v want 0 (not configured; the deny is carried by routing)", budget["perRunMaxTokens"])
	}
	if budget["action"] != "reject" {
		t.Errorf("budget.action %v want reject", budget["action"])
	}
	tel, ok := d["telemetry"].(map[string]any)
	if !ok || tel["bodyCapture"] != false {
		t.Errorf("telemetry.bodyCapture must be explicit false: %v", d["telemetry"])
	}
	egress, ok := d["mcpEgress"].(map[string]any)
	if !ok {
		t.Fatal("mcpEgress missing")
	}
	if al, ok := egress["allowlist"].([]any); !ok || len(al) != 0 {
		t.Errorf("mcpEgress.allowlist must be an explicit empty array (default-deny, S2.3): %v", egress["allowlist"])
	}
	a2a, ok := d["a2a"].(map[string]any)
	if !ok {
		t.Fatal("a2a missing")
	}
	if a2a["maxHops"] != float64(2) {
		t.Errorf("a2a.maxHops %v want the S4.3 default 2", a2a["maxHops"])
	}
	if peers, ok := a2a["peers"].([]any); !ok || len(peers) != 0 {
		t.Errorf("a2a.peers must be an explicit empty array (deny, S4.3): %v", a2a["peers"])
	}
	if d["policySetHash"] != goldenInput.PolicySetHash {
		t.Errorf("policySetHash %v", d["policySetHash"])
	}
	if d["decisionId"] != goldenInput.DecisionID {
		t.Errorf("decisionId %v", d["decisionId"])
	}
	// Attribution is optional and pre-resolved: an unknown workspace must
	// OMIT the field entirely (never render an empty string the gateway
	// could bind), and project_id has no source on the eval path today.
	if _, has := d["workspace_id"]; has {
		t.Error("workspace_id must be absent when the eval path does not know it")
	}
	if _, has := d["project_id"]; has {
		t.Error("project_id has no eval-path source; it must not render")
	}
}

func TestCompiledCarriesWorkspaceAttribution(t *testing.T) {
	in := goldenInput
	in.Workspace = "acme-robotics"
	doc, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatal(err)
	}
	if d["workspace_id"] != "acme-robotics" {
		t.Errorf("workspace_id %v want the pre-resolved eval workspace", d["workspace_id"])
	}
}

func TestCompileDeterministic(t *testing.T) {
	a, err := Compile(goldenInput)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Compile(goldenInput)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatal("compile must be deterministic for identical input")
	}
	if DocumentDigest(a) != DocumentDigest(b) {
		t.Fatal("document digest must be stable for identical bytes")
	}
	if !strings.HasPrefix(DocumentDigest(a), "sha256:") {
		t.Fatalf("digest %q", DocumentDigest(a))
	}
}

func TestCompileRefuses(t *testing.T) {
	if _, err := Compile(CompileInput{SubjectKind: "AgentDefinition", ArtifactPin: "sha256:aa", PolicySetHash: "s", DecisionID: "d"}); err == nil {
		t.Error("non-AgentRelease kinds are out of v1 scope")
	}
	if _, err := Compile(CompileInput{SubjectKind: "AgentRelease", PolicySetHash: "s", DecisionID: "d"}); err == nil {
		t.Error("empty artifact pin refuses")
	}
	if _, err := Compile(CompileInput{SubjectKind: "AgentRelease", ArtifactPin: "sha256:aa", DecisionID: "d"}); err == nil {
		t.Error("empty policySetHash refuses")
	}
	if _, err := Compile(CompileInput{SubjectKind: "AgentRelease", ArtifactPin: "sha256:aa", PolicySetHash: "s"}); err == nil {
		t.Error("empty decisionId refuses")
	}
}

var sandboxInput = SandboxInput{
	Namespace:     "wp-sbx-0192",
	Name:          "run-def",
	Digest:        "sha256:" + strings.Repeat("ef", 32),
	Provider:      "Gateway",
	Model:         "claude-sonnet-4-5",
	PolicySetHash: "sha256:" + strings.Repeat("cd", 32),
	DecisionID:    "0192abcdef",
}

// TestCompileSandboxShape pins the sandbox document's semantics: the
// definition's model routes and allowlists, everything else stays at the
// D10 posture (MCP default-deny, budget unconfigured at doc scope, no
// attribution — a digest shared by runs in many workspaces must never
// carry one of them as workspace_id).
func TestCompileSandboxShape(t *testing.T) {
	b, err := CompileSandbox(sandboxInput)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["schema"] != Schema {
		t.Errorf("schema %v", doc["schema"])
	}
	if doc["releaseDigest"] != sandboxInput.Digest {
		t.Errorf("releaseDigest %v want the definition digest", doc["releaseDigest"])
	}
	if doc["releaseRef"] != "wp-sbx-0192/run-def" {
		t.Errorf("releaseRef %v", doc["releaseRef"])
	}
	routing, _ := doc["routing"].(map[string]any)
	if routing["mode"] != "gateway" {
		t.Errorf("routing.mode %v", routing["mode"])
	}
	primary, _ := routing["primary"].(map[string]any)
	if primary["provider"] != "Gateway" || primary["model"] != "claude-sonnet-4-5" {
		t.Errorf("routing.primary %v want the definition's modelProfile verbatim", primary)
	}
	constraints, _ := doc["constraints"].(map[string]any)
	allow, _ := constraints["modelAllowlist"].([]any)
	if len(allow) != 1 || allow[0] != "claude-sonnet-4-5" {
		t.Errorf("modelAllowlist %v want exactly the definition's model", allow)
	}
	mcp, _ := doc["mcpEgress"].(map[string]any)
	if mcpAllow, ok := mcp["allowlist"].([]any); !ok || len(mcpAllow) != 0 {
		t.Errorf("mcpEgress.allowlist %v want the default-deny empty list", mcp["allowlist"])
	}
	if _, ok := doc["workspace_id"]; ok {
		t.Error("workspace_id must not be minted: attribution stays with the lease")
	}
	if doc["decisionId"] != sandboxInput.DecisionID || doc["policySetHash"] != sandboxInput.PolicySetHash {
		t.Errorf("linkage %v/%v", doc["decisionId"], doc["policySetHash"])
	}
}

func TestCompileSandboxRefuses(t *testing.T) {
	cases := map[string]SandboxInput{
		"no digest":        {},
		"no model":         {Digest: sandboxInput.Digest, Provider: "Gateway"},
		"no provider":      {Digest: sandboxInput.Digest, Model: "m"},
		"no policySetHash": {Digest: sandboxInput.Digest, Provider: "Gateway", Model: "m", DecisionID: "d"},
		"no decisionId":    {Digest: sandboxInput.Digest, Provider: "Gateway", Model: "m", PolicySetHash: "sha256:aa"},
	}
	for name, in := range cases {
		if _, err := CompileSandbox(in); err == nil {
			t.Errorf("%s: want refusal, a silently-denying or unattributable document must not mint", name)
		}
	}
}
