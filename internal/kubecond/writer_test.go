package kubecond

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gate/internal/audit"
)

// fakeAPI is the minimal CR surface the writer speaks to: one object,
// GET-serves / status-PUT-applies, with injected 404s (CREATE race) and
// 409s (conflict) and recorded PUT bodies. httptest-only — no
// client-go, no envtest in CI.
type fakeAPI struct {
	t    *testing.T
	srv  *httptest.Server
	mu   sync.Mutex
	obj  []byte
	gets int

	notFound  int // GET 404s to serve first
	conflicts int // PUT 409s to serve first
	oversize  int // serve a GET body this many bytes (over the response cap)
	puts      []string
}

func newFakeAPI(t *testing.T, obj string) *fakeAPI {
	f := &fakeAPI{t: t, obj: []byte(obj)}
	mux := http.NewServeMux()
	mux.HandleFunc("/apis/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.gets++
		switch {
		case r.Method == http.MethodGet:
			if !strings.HasSuffix(r.URL.Path, "/agentreleases/one") {
				http.NotFound(w, r)
				return
			}
			if f.oversize > 0 {
				w.Write(oversizedObject(f.oversize))
				return
			}
			if f.notFound > 0 {
				f.notFound--
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Write(f.obj)
		case r.Method == http.MethodPut:
			if !strings.HasSuffix(r.URL.Path, "/status") {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			body, _ := io.ReadAll(r.Body)
			if f.conflicts > 0 {
				f.conflicts--
				// Bump the live resourceVersion so a stale splice would
				// PUT the old RV — the re-GET must see 101.
				f.obj = []byte(strings.Replace(string(f.obj), `"resourceVersion":"100"`, `"resourceVersion":"101"`, 1))
				w.WriteHeader(http.StatusConflict)
				return
			}
			f.puts = append(f.puts, string(body))
			f.obj = body
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAPI) writer() *Writer {
	w, err := New(f.srv.URL, "", nil)
	if err != nil {
		f.t.Fatal(err)
	}
	w.retryWait = time.Millisecond
	return w
}

// await polls until cond holds — the stamps are async by contract. cond
// does its own locking.
func (f *fakeAPI) await(cond func() bool) bool {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return cond()
}

func (f *fakeAPI) putCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.puts)
}

func releaseObject(spec map[string]any, conditions []any) []byte {
	if conditions == nil {
		conditions = []any{}
	}
	obj := map[string]any{
		"apiVersion": APIGroup + "/" + APIVersion,
		"kind":       "AgentRelease",
		"metadata":   map[string]any{"name": "one", "namespace": "ai-agents", "generation": 3, "resourceVersion": "100"},
		"spec":       spec,
		"status":     map[string]any{"conditions": conditions},
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		panic(err)
	}
	return raw
}

func conditionsOf(t *testing.T, putBody string) []map[string]any {
	t.Helper()
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(putBody))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		t.Fatalf("put body not json: %v", err)
	}
	status, _ := obj["status"].(map[string]any)
	if status == nil {
		t.Fatalf("put body has no status: %s", putBody)
	}
	conds, _ := status["conditions"].([]any)
	out := make([]map[string]any, 0, len(conds))
	for _, c := range conds {
		cm, _ := c.(map[string]any)
		out = append(out, cm)
	}
	return out
}

func findCondition(conds []map[string]any, typ string) map[string]any {
	for _, c := range conds {
		if c["type"] == typ {
			return c
		}
	}
	return nil
}

func TestParkStampsPending(t *testing.T) {
	f := newFakeAPI(t, string(releaseObject(map[string]any{"artifact": map[string]any{"digest": "sha256:0011"}}, nil)))
	w := f.writer()
	w.ParkAsync("AgentRelease", "ai-agents", "one", "01ABC", []string{"r.req", "gate.baseline.x"})
	if !f.await(func() bool { return f.putCount() == 1 }) {
		t.Fatalf("park never stamped, gets=%d", f.gets)
	}
	conds := conditionsOf(t, f.puts[0])
	c := findCondition(conds, ConditionType)
	if c == nil {
		t.Fatalf("PolicyCompliant missing: %v", conds)
	}
	if c["status"] != "False" || c["reason"] != ReasonPending {
		t.Fatalf("park condition wrong: %v", c)
	}
	if c["message"] != "approval 01ABC pending (rules: r.req, gate.baseline.x)" {
		t.Fatalf("message wrong: %v", c["message"])
	}
	// observedGeneration rides the live metadata.generation.
	if n, ok := c["observedGeneration"].(json.Number); !ok || n.String() != "3" {
		t.Fatalf("observedGeneration wrong: %v", c["observedGeneration"])
	}
	if _, ok := c["lastTransitionTime"]; !ok {
		t.Fatal("lastTransitionTime missing")
	}
}

func TestUpsertMirrorsSetStatusCondition(t *testing.T) {
	t0 := "2026-11-22T00:00:00Z"
	f := newFakeAPI(t, string(releaseObject(map[string]any{}, []any{
		map[string]any{"type": ConditionType, "status": "False", "reason": ReasonPending,
			"message": "old", "lastTransitionTime": t0, "observedGeneration": 3},
		map[string]any{"type": "Ready", "status": "True", "reason": "Ready", "message": "", "lastTransitionTime": t0},
	})))
	w := f.writer()
	w.now = func() time.Time { return time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC) }
	if err := w.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "one", want: Condition{
		Type: ConditionType, Status: "True", Reason: ReasonApproved, Message: "approval 01ABC approved",
	}}); err != nil {
		t.Fatal(err)
	}
	if f.putCount() != 1 {
		t.Fatalf("want one put, got %d", f.putCount())
	}
	conds := conditionsOf(t, f.puts[0])
	c := findCondition(conds, ConditionType)
	if c["status"] != "True" || c["reason"] != ReasonApproved {
		t.Fatalf("satisfied condition wrong: %v", c)
	}
	if c["lastTransitionTime"] == t0 {
		t.Fatal("status flip must move lastTransitionTime")
	}
	firstLT := c["lastTransitionTime"].(string)
	// Foreign conditions preserved (R-op-07 mirror).
	if r := findCondition(conds, "Ready"); r == nil || r["status"] != "True" {
		t.Fatalf("Ready condition clobbered: %v", conds)
	}
	// Same-status re-stamp keeps lastTransitionTime but refreshes message.
	if err := w.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "one", want: Condition{
		Type: ConditionType, Status: "True", Reason: ReasonApproved, Message: "approval 02DEF approved",
	}}); err != nil {
		t.Fatal(err)
	}
	conds = conditionsOf(t, f.puts[1])
	c = findCondition(conds, ConditionType)
	if c["message"] != "approval 02DEF approved" {
		t.Fatalf("message not refreshed: %v", c)
	}
	if c["lastTransitionTime"] != firstLT {
		t.Fatalf("same-status re-stamp must keep lastTransitionTime: %v vs %v", c["lastTransitionTime"], firstLT)
	}
	// Identical condition → idempotent no-write.
	before := f.putCount()
	if err := w.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "one", want: Condition{
		Type: ConditionType, Status: "True", Reason: ReasonApproved, Message: "approval 02DEF approved",
	}}); err != nil {
		t.Fatal(err)
	}
	if f.putCount() != before {
		t.Fatalf("identical condition must not write, got %d puts", f.putCount()-before)
	}
}

func TestConflictReGETsNeverStaleSplice(t *testing.T) {
	f := newFakeAPI(t, string(releaseObject(map[string]any{}, nil)))
	f.conflicts = 1
	w := f.writer()
	if err := w.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "one", want: Condition{
		Type: ConditionType, Status: "False", Reason: ReasonDenied, Message: "approval 01ABC denied",
	}}); err != nil {
		t.Fatal(err)
	}
	if f.putCount() != 1 {
		t.Fatalf("want one landed put after the 409, got %d", f.putCount())
	}
	// The landed splice must carry the re-GETted resourceVersion (101) —
	// a stale retry would have carried 100 and been refused again.
	if !strings.Contains(f.puts[0], `"resourceVersion":"101"`) {
		t.Fatalf("stale splice: %s", f.puts[0])
	}
	if findCondition(conditionsOf(t, f.puts[0]), ConditionType)["reason"] != ReasonDenied {
		t.Fatal("denied condition missing after conflict retry")
	}
}

func TestCreateRaceBounded(t *testing.T) {
	f := newFakeAPI(t, string(releaseObject(map[string]any{}, nil)))
	f.notFound = 2
	w := f.writer()
	if err := w.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "one", want: Condition{
		Type: ConditionType, Status: "False", Reason: ReasonPending, Message: "approval 01ABC pending",
	}}); err != nil {
		t.Fatal(err)
	}
	if f.putCount() != 1 {
		t.Fatalf("stamp missing after create-race retries: %d", f.putCount())
	}
	// Exhausted 404s are an error — the missed-stamp window, logged by the
	// async wrapper.
	f2 := newFakeAPI(t, string(releaseObject(map[string]any{}, nil)))
	f2.notFound = 100
	w2 := f2.writer()
	err := w2.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "one", want: Condition{
		Type: ConditionType, Status: "False", Reason: ReasonPending, Message: "x",
	}})
	if err == nil || !strings.Contains(err.Error(), "not persisted after") {
		t.Fatalf("exhausted create race must error, got %v", err)
	}
}

func TestSatisfiedDigestGate(t *testing.T) {
	obj := releaseObject(map[string]any{"artifact": map[string]any{"digest": "sha256:0011"}}, []any{
		map[string]any{"type": ConditionType, "status": "False", "reason": ReasonPending,
			"message": "parked", "lastTransitionTime": "2026-11-22T00:00:00Z", "observedGeneration": 3},
	})
	bindDigest, err := audit.ObjectSpecDigest(obj)
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeAPI(t, string(obj))
	w := f.writer()
	if err := w.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "one", bindDigest: bindDigest, want: Condition{
		Type: ConditionType, Status: "True", Reason: ReasonApproved, Message: "approval 01ABC approved",
	}}); err != nil {
		t.Fatal(err)
	}
	if f.putCount() != 1 {
		t.Fatal("matching live spec must stamp satisfied")
	}
	c := findCondition(conditionsOf(t, f.puts[0]), ConditionType)
	if c["status"] != "True" || c["reason"] != ReasonApproved {
		t.Fatalf("satisfied stamp wrong: %v", c)
	}
	// A moved live spec stays parked — logged, no write.
	f2 := newFakeAPI(t, string(releaseObject(map[string]any{"artifact": map[string]any{"digest": "sha256:MOVED"}}, nil)))
	w2 := f2.writer()
	if err := w2.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "one", bindDigest: bindDigest, want: Condition{
		Type: ConditionType, Status: "True", Reason: ReasonApproved, Message: "approval 01ABC approved",
	}}); err != nil {
		t.Fatalf("staying parked is not an error: %v", err)
	}
	if f2.putCount() != 0 {
		t.Fatalf("moved spec must not stamp, got %d puts", f2.putCount())
	}
}

func TestDeniedAndExpiredVerbs(t *testing.T) {
	f := newFakeAPI(t, string(releaseObject(map[string]any{}, nil)))
	w := f.writer()
	w.DeniedAsync("AgentRelease", "ai-agents", "one", "01ABC", nil)
	if !f.await(func() bool { return f.putCount() == 1 }) {
		t.Fatal("denied stamp missing")
	}
	c := findCondition(conditionsOf(t, f.puts[0]), ConditionType)
	if c["status"] != "False" || c["reason"] != ReasonDenied || c["message"] != "approval 01ABC denied" {
		t.Fatalf("denied condition wrong: %v", c)
	}
	f.mu.Lock()
	f.puts = nil
	f.mu.Unlock()
	w.ExpiredAsync("AgentRelease", "ai-agents", "one", "01ABC", []string{"r.req"})
	if !f.await(func() bool { return f.putCount() == 1 }) {
		t.Fatal("expired stamp missing")
	}
	c = findCondition(conditionsOf(t, f.puts[0]), ConditionType)
	if c["status"] != "False" || c["reason"] != ReasonExpired || c["message"] != "approval 01ABC expired (rules: r.req)" {
		t.Fatalf("expired condition wrong: %v", c)
	}
}

// TestAllowedStampsPolicyAllowed pins the §4.11 plain-allow stamp: an
// enforcing allow writes True/PolicyAllowed — the positive signal the
// operator renders on (absent = no render under --policy-gate). No bind
// digest: the upsert is what flips a previously-parked CR whose
// re-admission now allows.
func TestAllowedStampsPolicyAllowed(t *testing.T) {
	f := newFakeAPI(t, string(releaseObject(map[string]any{}, nil)))
	w := f.writer()
	w.AllowedAsync("AgentRelease", "ai-agents", "one", []string{"gate.deploy.default-allow"})
	if !f.await(func() bool { return f.putCount() == 1 }) {
		t.Fatal("allow stamp missing")
	}
	c := findCondition(conditionsOf(t, f.puts[0]), ConditionType)
	if c == nil {
		t.Fatalf("PolicyCompliant missing: %v", conditionsOf(t, f.puts[0]))
	}
	if c["status"] != "True" || c["reason"] != ReasonAllowed {
		t.Fatalf("allow condition wrong: %v", c)
	}
	if c["message"] != "allowed by rules: gate.deploy.default-allow" {
		t.Fatalf("message wrong: %v", c["message"])
	}
	if n, ok := c["observedGeneration"].(json.Number); !ok || n.String() != "3" {
		t.Fatalf("observedGeneration wrong: %v", c["observedGeneration"])
	}
	// Empty rule list reads as a default-posture allow, not a dangling list.
	f.mu.Lock()
	f.puts = nil
	f.mu.Unlock()
	w.AllowedAsync("AgentRelease", "ai-agents", "one", nil)
	if !f.await(func() bool { return f.putCount() == 1 }) {
		t.Fatal("second allow stamp missing")
	}
	c = findCondition(conditionsOf(t, f.puts[0]), ConditionType)
	if c["message"] != "allowed (no rules matched)" {
		t.Fatalf("empty-rules message wrong: %v", c["message"])
	}
}

func TestUnknownKindRefusedBeforeHTTP(t *testing.T) {
	f := newFakeAPI(t, string(releaseObject(map[string]any{}, nil)))
	w := f.writer()
	err := w.stamp(stampOp{kind: "Widget", ns: "ai-agents", name: "one", want: Condition{
		Type: ConditionType, Status: "False", Reason: ReasonPending, Message: "x",
	}})
	if err == nil || !strings.Contains(err.Error(), "no plural mapping") {
		t.Fatalf("unknown kind must refuse locally, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gets != 0 {
		t.Fatalf("no HTTP expected, got %d gets", f.gets)
	}
}

// oversizedObject is a valid AgentRelease whose metadata label padding
// pushes the body past the response cap — the cap truncates it, and the
// truncated JSON must fail the decode.
func oversizedObject(pad int) []byte {
	obj := append([]byte(`{"apiVersion":"weftplane.io/v1","kind":"AgentRelease","metadata":{"name":"one","labels":{"pad":"`),
		bytes.Repeat([]byte("a"), pad)...)
	return append(obj, []byte(`"}},"spec":{"artifact":{"digest":"sha256:0011"}},"status":{}}`)...)
}

// TestOversizedResponseAbortsStamp pins the 2MiB response cap (batch-2
// LOW-4): a body over the cap truncates, the decode fails closed, and the
// stamp aborts with no PUT — the apiserver ceiling is honored even when
// the peer misbehaves.
func TestOversizedResponseAbortsStamp(t *testing.T) {
	f := newFakeAPI(t, string(releaseObject(map[string]any{}, nil)))
	f.oversize = maxResponseBytes + 1
	f.writer().AllowedAsync("AgentRelease", "ai-agents", "one", nil)
	if !f.await(func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.gets > 0
	}) {
		t.Fatal("oversized GET never attempted")
	}
	time.Sleep(300 * time.Millisecond)
	if n := f.putCount(); n != 0 {
		t.Fatalf("oversized response must abort the stamp, got %d puts", n)
	}
}

// TestValidateSubject pins the DNS-1123 guard (batch-2 LOW-3): namespaces
// are labels, names are subdomains, and anything else is a corrupted
// subject refused before it can retarget the request path.
func TestValidateSubject(t *testing.T) {
	cases := []struct {
		ns, name string
		wantErr  bool
	}{
		{"ai-agents", "one", false},
		{"ai-agents", "sre-assistant.prod.svc", false},
		{"", "one", true},
		{"ai-agents", "", true},
		{"ai/agents", "one", true},
		{"ai-agents", "bad?name", true},
		{"ai-agents", "bad#name", true},
		{"AI-AGENTS", "one", true},
		{"ai-agents", "BadName", true},
		{"ai-agents", "-lead", true},
		{"ai-agents", "trail-", true},
		{"ai-agents", "a..b", true},
		{strings.Repeat("n", 64), "one", true},
		{"ai-agents", strings.Repeat("a.", 127) + "a", true},
	}
	for _, c := range cases {
		err := validateSubject(c.ns, c.name)
		if (err != nil) != c.wantErr {
			t.Errorf("validateSubject(%q, %q) err=%v, wantErr=%v", c.ns, c.name, err, c.wantErr)
		}
	}
}

func TestInvalidSubjectRefusedBeforeHTTP(t *testing.T) {
	f := newFakeAPI(t, string(releaseObject(map[string]any{}, nil)))
	w := f.writer()
	err := w.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "bad/name", want: Condition{
		Type: ConditionType, Status: "False", Reason: ReasonPending, Message: "x",
	}})
	if err == nil || !strings.Contains(err.Error(), "DNS-1123") {
		t.Fatalf("invalid subject must refuse with DNS-1123, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gets != 0 {
		t.Fatalf("no HTTP expected, got %d gets", f.gets)
	}
}

func TestRoundTripPreservesIntegerFields(t *testing.T) {
	obj := `{"apiVersion":"agents.weftplane.io/v1alpha1","kind":"AgentRelease","metadata":{"name":"one","namespace":"ai-agents","generation":3,"resourceVersion":"100"},"spec":{"replicas":9007199254740993},"status":{"conditions":[]}}`
	f := newFakeAPI(t, obj)
	w := f.writer()
	if err := w.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "one", want: Condition{
		Type: ConditionType, Status: "False", Reason: ReasonPending, Message: "x",
	}}); err != nil {
		t.Fatal(err)
	}
	if f.putCount() != 1 {
		t.Fatal("stamp missing")
	}
	if !strings.Contains(f.puts[0], `"replicas":9007199254740993`) {
		t.Fatalf("UseNumber round-trip failed — int64 mangled: %s", f.puts[0])
	}
}

// The AgentDefinition CRD requires a top-level status.observedGeneration
// alongside the conditions — without it the status PUT 422s (Required
// value) and the PolicyAllowed stamp never lands. The splice must stamp
// it from the live generation on every write, and account for it in the
// idempotence check.
func TestStampCarriesTopLevelObservedGeneration(t *testing.T) {
	f := newFakeAPI(t, string(releaseObject(map[string]any{}, []any{})))
	w := f.writer()
	if err := w.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "one", want: Condition{
		Type: ConditionType, Status: "True", Reason: "PolicyAllowed", Message: "m",
	}}); err != nil {
		t.Fatal(err)
	}
	if f.putCount() != 1 {
		t.Fatal("stamp missing")
	}
	var body struct {
		Status struct {
			ObservedGeneration int64            `json:"observedGeneration"`
			Conditions         []map[string]any `json:"conditions"`
		} `json:"status"`
	}
	if err := json.Unmarshal([]byte(f.puts[0]), &body); err != nil {
		t.Fatal(err)
	}
	if body.Status.ObservedGeneration != 3 {
		t.Fatalf("status.observedGeneration = %d, want the live generation 3", body.Status.ObservedGeneration)
	}
	c := findCondition(body.Status.Conditions, ConditionType)
	if c == nil {
		t.Fatal("condition missing from the PUT")
	}
	if og, ok := c["observedGeneration"].(float64); !ok || int64(og) != 3 {
		t.Fatalf("condition observedGeneration = %v, want 3", c["observedGeneration"])
	}
	// Idempotence: an unchanged stamp with a matching top-level generation
	// must still not write.
	before := f.putCount()
	if err := w.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "one", want: Condition{
		Type: ConditionType, Status: "True", Reason: "PolicyAllowed", Message: "m",
	}}); err != nil {
		t.Fatal(err)
	}
	if f.putCount() != before {
		t.Fatalf("identical stamp must not write, got %d extra puts", f.putCount()-before)
	}
}

// The AgentRelease CRD requires status.revision and status.appliedFleetRevision
// on every status write (§5.6) — a fresh CR with an empty status 422s the PUT
// unless the splice seeds the pair. Seeding must not overwrite values the
// operator already wrote.
func TestAgentReleaseStatusSeedsRequiredRevisions(t *testing.T) {
	raw := `{"apiVersion":"agents.weftplane.io/v1alpha1","kind":"AgentRelease","metadata":{"name":"one","namespace":"ai-agents","generation":3,"resourceVersion":"100"},"spec":{},"status":{}}`
	f := newFakeAPI(t, raw)
	w := f.writer()
	if err := w.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "one", want: Condition{
		Type: ConditionType, Status: "False", Reason: ReasonPending, Message: "m",
	}}); err != nil {
		t.Fatal(err)
	}
	var body struct {
		Status map[string]json.RawMessage `json:"status"`
	}
	if err := json.Unmarshal([]byte(f.puts[0]), &body); err != nil {
		t.Fatal(err)
	}
	if got := string(body.Status["revision"]); got != "3" {
		t.Fatalf("status.revision = %s, want the live generation 3", got)
	}
	if got := string(body.Status["appliedFleetRevision"]); got != "0" {
		t.Fatalf("status.appliedFleetRevision = %s, want 0", got)
	}

	existing := `{"apiVersion":"agents.weftplane.io/v1alpha1","kind":"AgentRelease","metadata":{"name":"one","namespace":"ai-agents","generation":4,"resourceVersion":"101"},"spec":{},"status":{"observedGeneration":3,"revision":7,"appliedFleetRevision":2,"conditions":[]}}`
	f2 := newFakeAPI(t, existing)
	w2 := f2.writer()
	if err := w2.stamp(stampOp{kind: "AgentRelease", ns: "ai-agents", name: "one", want: Condition{
		Type: ConditionType, Status: "False", Reason: ReasonPending, Message: "m",
	}}); err != nil {
		t.Fatal(err)
	}
	var body2 struct {
		Status map[string]json.RawMessage `json:"status"`
	}
	if err := json.Unmarshal([]byte(f2.puts[0]), &body2); err != nil {
		t.Fatal(err)
	}
	if string(body2.Status["revision"]) != "7" || string(body2.Status["appliedFleetRevision"]) != "2" {
		t.Fatalf("existing revisions overwritten: revision=%s appliedFleetRevision=%s", body2.Status["revision"], body2.Status["appliedFleetRevision"])
	}

	out, err := w.spliceCondition([]byte(`{"apiVersion":"agents.weftplane.io/v1alpha1","kind":"AgentDefinition","metadata":{"name":"d","namespace":"ai-agents","generation":2},"status":{}}`), "AgentDefinition", Condition{
		Type: ConditionType, Status: "True", Reason: ReasonAllowed, Message: "m",
	})
	if err != nil {
		t.Fatal(err)
	}
	var other struct {
		Status map[string]any `json:"status"`
	}
	if err := json.Unmarshal(out, &other); err != nil {
		t.Fatal(err)
	}
	if _, ok := other.Status["revision"]; ok {
		t.Fatalf("AgentDefinition status must not be seeded with revision: %v", other.Status)
	}
	if _, ok := other.Status["appliedFleetRevision"]; ok {
		t.Fatalf("AgentDefinition status must not be seeded with appliedFleetRevision: %v", other.Status)
	}
}

func TestInClusterRequiresEnv(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT_HTTPS", "")
	if _, err := InCluster(); err == nil {
		t.Fatal("InCluster outside a pod must refuse")
	}
}

func TestNewRejectsBadCA(t *testing.T) {
	if _, err := New("https://x", "", []byte("not a pem")); err == nil {
		t.Fatal("bad CA must refuse")
	}
}

// TestConditionVocabularyLiterals pins the §4.11 reason strings against
// string literals: the vocabulary is wire-facing (core's resume path and
// the operator's render gate match these exact values), so constant drift
// must fail here rather than pass constant-to-constant comparisons.
func TestConditionVocabularyLiterals(t *testing.T) {
	if ConditionType != "PolicyCompliant" {
		t.Fatalf(`ConditionType = %q, want "PolicyCompliant"`, ConditionType)
	}
	if ReasonPending != "ApprovalPending" {
		t.Fatalf(`ReasonPending = %q, want "ApprovalPending"`, ReasonPending)
	}
	if ReasonApproved != "Approved" {
		t.Fatalf(`ReasonApproved = %q, want "Approved"`, ReasonApproved)
	}
	if ReasonDenied != "ApprovalDenied" {
		t.Fatalf(`ReasonDenied = %q, want "ApprovalDenied"`, ReasonDenied)
	}
	if ReasonExpired != "ApprovalExpired" {
		t.Fatalf(`ReasonExpired = %q, want "ApprovalExpired"`, ReasonExpired)
	}
	if ReasonAllowed != "PolicyAllowed" {
		t.Fatalf(`ReasonAllowed = %q, want "PolicyAllowed"`, ReasonAllowed)
	}
}
