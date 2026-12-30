package admission

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/weftplane/weftplane-gate/internal/approval"
	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/gatev1"
	"github.com/weftplane/weftplane-gate/internal/kubecond"
	"github.com/weftplane/weftplane-gate/internal/policy"
)

// conditionFake is the minimal CR API surface the writer talks to, pointed
// at one live object — the wiring pins observe the PUT bodies.
type conditionFake struct {
	srv  *httptest.Server
	mu   sync.Mutex
	obj  []byte
	puts []string
}

func newConditionFake(t *testing.T, obj map[string]any) *conditionFake {
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	f := &conditionFake{obj: raw}
	mux := http.NewServeMux()
	mux.HandleFunc("/apis/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			w.Write(f.obj)
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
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

func (f *conditionFake) putCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.puts)
}

func (f *conditionFake) await(cond func() bool) bool {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return cond()
}

// conditionObject is the live CR as the apiserver holds it — generation 2,
// spec matching bindObject's artifact pin unless overridden.
func conditionObject(spec map[string]any) map[string]any {
	return map[string]any{
		"apiVersion": "agents.weftplane.io/v1alpha1",
		"kind":       "AgentRelease",
		"metadata":   map[string]any{"name": "one", "namespace": "ai-agents", "generation": 2, "resourceVersion": "9"},
		"spec":       spec,
		"status":     map[string]any{"conditions": []any{}},
	}
}

func conditionWriter(t *testing.T, url string) *kubecond.Writer {
	t.Helper()
	w, err := kubecond.New(url, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// stampedCondition extracts the PolicyCompliant condition from a recorded
// PUT body.
func stampedCondition(t *testing.T, body string) map[string]any {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal([]byte(body), &obj); err != nil {
		t.Fatalf("put body not json: %v", err)
	}
	status, _ := obj["status"].(map[string]any)
	conds, _ := status["conditions"].([]any)
	for _, c := range conds {
		if cm, ok := c.(map[string]any); ok && cm["type"] == kubecond.ConditionType {
			return cm
		}
	}
	t.Fatalf("no PolicyCompliant condition in %s", body)
	return nil
}

// TestParkStampedAfterBind pins the async park: a require-
// approval bind stamps PolicyCompliant=False/ApprovalPending on the live
// CR post-response — core's §6.4 resume path waits on exactly this.
func TestParkStampedAfterBind(t *testing.T) {
	g, _, _ := approvalBindingGate(t)
	f := newConditionFake(t, conditionObject(map[string]any{
		"artifact": map[string]any{"digest": testDigest, "repository": testRepo},
	}))
	g.Conditions = conditionWriter(t, f.srv.URL)
	if _, err := g.Admit(context.Background(), bindEval(nil)); err != nil {
		t.Fatal(err)
	}
	if !f.await(func() bool { return f.putCount() > 0 }) {
		t.Fatal("park stamp never landed")
	}
	c := stampedCondition(t, f.puts[0])
	if c["status"] != "False" || c["reason"] != kubecond.ReasonPending {
		t.Fatalf("park condition wrong: %v", c)
	}
	if n, ok := c["observedGeneration"].(float64); !ok || n != 2 {
		t.Fatalf("observedGeneration must ride the live generation: %v", c["observedGeneration"])
	}
}

// TestSatisfiedStampedAfterQuorumDecide pins the wire-level satisfied
// flip: a quorum decide stamps True/Approved when the live CR's spec
// still hashes to the bind digest (the bind-digest re-check).
func TestSatisfiedStampedAfterQuorumDecide(t *testing.T) {
	g, _ := seedApprovals(t, time.Now())
	f := newConditionFake(t, conditionObject(map[string]any{
		"artifact": map[string]any{"digest": testDigest, "repository": testRepo},
	}))
	g.Conditions = conditionWriter(t, f.srv.URL)
	client := approvalClient(t, g, "0192human")
	res, err := client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{Workspace: "ws-a"}))
	if err != nil {
		t.Fatal(err)
	}
	id := res.Msg.Approvals[0].Id
	if _, err := client.DecideApproval(context.Background(),
		decideReq(id, "0192human", "approve", bindObjValue(t))); err != nil {
		t.Fatal(err)
	}
	if !f.await(func() bool { return f.putCount() > 0 }) {
		t.Fatal("satisfied stamp never landed")
	}
	c := stampedCondition(t, f.puts[0])
	if c["status"] != "True" || c["reason"] != kubecond.ReasonApproved {
		t.Fatalf("satisfied condition wrong: %v", c)
	}
}

// TestSatisfiedStaysParkedOnLiveSpecMove pins the projection's live half:
// the wire decide's field-6 check passes, but the live CR's spec moved off
// the bind digest — the stamp must NOT land (stay parked).
func TestSatisfiedStaysParkedOnLiveSpecMove(t *testing.T) {
	g, _ := seedApprovals(t, time.Now())
	f := newConditionFake(t, conditionObject(map[string]any{
		"artifact": map[string]any{"digest": "sha256:" + d64('9'), "repository": testRepo},
	}))
	g.Conditions = conditionWriter(t, f.srv.URL)
	client := approvalClient(t, g, "0192human")
	res, err := client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{Workspace: "ws-a"}))
	if err != nil {
		t.Fatal(err)
	}
	id := res.Msg.Approvals[0].Id
	if _, err := client.DecideApproval(context.Background(),
		decideReq(id, "0192human", "approve", bindObjValue(t))); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		if f.putCount() > 0 {
			t.Fatalf("moved live spec must stay parked, got %d puts", f.putCount())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestDenyQuorumStampsDenied pins the deny-quorum flip: an immediate deny
// stamps False/ApprovalDenied (NEW string — design-gate matrix amend).
func TestDenyQuorumStampsDenied(t *testing.T) {
	g, _ := seedApprovals(t, time.Now())
	f := newConditionFake(t, conditionObject(map[string]any{
		"artifact": map[string]any{"digest": testDigest, "repository": testRepo},
	}))
	g.Conditions = conditionWriter(t, f.srv.URL)
	client := approvalClient(t, g, "0192human")
	res, err := client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{Workspace: "ws-a"}))
	if err != nil {
		t.Fatal(err)
	}
	id := res.Msg.Approvals[0].Id
	if _, err := client.DecideApproval(context.Background(),
		decideReq(id, "0192human", "deny", bindObjValue(t))); err != nil {
		t.Fatal(err)
	}
	if !f.await(func() bool { return f.putCount() > 0 }) {
		t.Fatal("denied stamp never landed")
	}
	c := stampedCondition(t, f.puts[0])
	if c["status"] != "False" || c["reason"] != kubecond.ReasonDenied {
		t.Fatalf("denied condition wrong: %v", c)
	}
}

// TestSweepReStampsExpired pins the sweep's bounded re-stamp: CRs the
// sweep holds expired records for get False/ApprovalExpired.
func TestSweepReStampsExpired(t *testing.T) {
	g, _, _ := approvalBindingGate(t)
	f := newConditionFake(t, conditionObject(map[string]any{
		"artifact": map[string]any{"digest": testDigest, "repository": testRepo},
	}))
	g.Conditions = conditionWriter(t, f.srv.URL)
	if _, err := g.Admit(context.Background(), bindEval(nil)); err != nil {
		t.Fatal(err)
	}
	g.Now = func() time.Time { t, _ := time.Parse(time.RFC3339, testNow); return t.Add(25 * time.Hour) }
	if swept := g.SweepApprovals(); len(swept) != 1 {
		t.Fatalf("want one swept, got %v", swept)
	}
	if !f.await(func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, p := range f.puts {
			if strings.Contains(p, kubecond.ReasonExpired) {
				return true
			}
		}
		return false
	}) {
		t.Fatalf("expired re-stamp missing, puts=%d", f.putCount())
	}
}

// TestWriterOffParksForever pins the writer-off posture at the Gate surface: nil
// Conditions never breaks admission — the park is simply never written
// (fail-closed; main warns).
func TestWriterOffParksForever(t *testing.T) {
	g, _, svc := approvalBindingGate(t)
	if g.Conditions != nil {
		t.Fatal("writer must default off")
	}
	if _, err := g.Admit(context.Background(), bindEval(nil)); err != nil {
		t.Fatal(err)
	}
	if got, _ := svc.Store.List(); len(got) != 1 {
		t.Fatalf("binding must still land, got %d", len(got))
	}
	if got, _ := svc.Store.List(); got[0].Status != approval.StatusPending {
		t.Fatalf("approval must stay pending, got %s", got[0].Status)
	}
}

// TestAllowedStampedAfterPlainAdmit pins the §4.11 admit-stamp: a plain
// enforcing allow writes True/PolicyAllowed post-response — the positive
// signal the operator's render gate requires (agentrelease_controller
// renders only on PolicyCompliant=True under --policy-gate).
func TestAllowedStampedAfterPlainAdmit(t *testing.T) {
	g, _, _, _ := testGate(t)
	f := newConditionFake(t, conditionObject(map[string]any{
		"artifact": map[string]any{"digest": testDigest, "repository": testRepo},
	}))
	g.Conditions = conditionWriter(t, f.srv.URL)
	v, err := g.Admit(context.Background(), bindEval(nil))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow {
		t.Fatalf("want plain allow, got %s", v.Decision)
	}
	if !f.await(func() bool { return f.putCount() > 0 }) {
		t.Fatal("allow stamp never landed")
	}
	c := stampedCondition(t, f.puts[0])
	if c["status"] != "True" || c["reason"] != kubecond.ReasonAllowed {
		t.Fatalf("allow condition wrong: %v", c)
	}
}

// TestStampNeverFiresWhenTheRecordFails pins the record-before-stamp
// ordering: the condition is the fan-out of a RECORDED allow — an audit
// write failure denies fail-closed and must leave the writer silent, or a
// reordered stamp could flip a parked CR to True/PolicyAllowed after a
// deny (operator renders an unapproved release).
func TestStampNeverFiresWhenTheRecordFails(t *testing.T) {
	g, _, _, _ := testGate(t)
	g.Writer = &failingWriter{err: errors.New("db down")}
	f := newConditionFake(t, conditionObject(map[string]any{
		"artifact": map[string]any{"digest": testDigest, "repository": testRepo},
	}))
	g.Conditions = conditionWriter(t, f.srv.URL)
	v, err := g.Admit(context.Background(), bindEval(nil))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionDeny || v.Reason != audit.ReasonFailClosedAudit {
		t.Fatalf("want fail-closed deny, got %+v", v)
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if f.putCount() > 0 {
			t.Fatalf("stamp fired on an unrecorded verdict, got %d puts", f.putCount())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestAdvisoryAllowStampsNothing pins the advisory boundary: the §6.2
// eval API may return allow but never writes conditions.
func TestAdvisoryAllowStampsNothing(t *testing.T) {
	g, _, _, _ := testGate(t)
	f := newConditionFake(t, conditionObject(map[string]any{
		"artifact": map[string]any{"digest": testDigest, "repository": testRepo},
	}))
	g.Conditions = conditionWriter(t, f.srv.URL)
	ev := bindEval(nil)
	ev.EvalPoint = audit.EvalPublish
	v, err := g.Evaluate(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow {
		t.Fatalf("want advisory allow, got %s", v.Decision)
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if f.putCount() > 0 {
			t.Fatalf("advisory allow must stamp nothing, got %d puts", f.putCount())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A dry-run allow stamps nothing: the condition fan-out is a write.
func TestAdmissionDryRunAllowStampsNothing(t *testing.T) {
	g, _, _, _ := testGate(t)
	f := newConditionFake(t, conditionObject(map[string]any{
		"artifact": map[string]any{"digest": testDigest, "repository": testRepo},
	}))
	g.Conditions = conditionWriter(t, f.srv.URL)
	ev := bindEval(nil)
	ev.DryRun = true
	v, err := g.Admit(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow {
		t.Fatalf("want allow, got %+v", v)
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if f.putCount() > 0 {
			t.Fatalf("dry-run allow must stamp nothing, got %d puts", f.putCount())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestRequireApprovalAdmitStampsNoAllowed pins that the park is the only
// admit-path stamp for a require-approval verdict: ApprovalPending lands,
// PolicyAllowed never does.
func TestRequireApprovalAdmitStampsNoAllowed(t *testing.T) {
	g, _, _ := approvalBindingGate(t)
	f := newConditionFake(t, conditionObject(map[string]any{
		"artifact": map[string]any{"digest": testDigest, "repository": testRepo},
	}))
	g.Conditions = conditionWriter(t, f.srv.URL)
	if _, err := g.Admit(context.Background(), bindEval(nil)); err != nil {
		t.Fatal(err)
	}
	if !f.await(func() bool { return f.putCount() == 1 }) {
		t.Fatalf("park stamp missing, puts=%d", f.putCount())
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		extra := len(f.puts)
		f.mu.Unlock()
		if extra > 1 {
			t.Fatalf("require-approval admit must stamp exactly the park, got %d puts", extra)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if c := stampedCondition(t, f.puts[0]); c["reason"] != kubecond.ReasonPending {
		t.Fatalf("sole stamp must be the park, got %v", c)
	}
}

// TestIntermediateDecideStampsNothing: with a 2-approval
// quorum, the FIRST approve leaves the record pending and the wiring stamps
// nothing — only the quorum-satisfied decide (or its deny) writes.
func TestIntermediateDecideStampsNothing(t *testing.T) {
	now := time.Now()
	engine, err := policy.NewEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := &approval.Service{
		Store: approval.NewStore(),
		Now:   func() time.Time { return now },
		Identity: func(p string) (bool, []string, error) {
			return p == "0192human", []string{"team-sre"}, nil
		},
		Eligibility: func(string, []approval.ApproverRef) (bool, []string, error) {
			return true, []string{"team-sre"}, nil
		},
	}
	if _, err := svc.Store.Create(&approval.Approval{
		DecisionID: "d1", ChangeDigest: derivedDigest(t), SubjectKind: "AgentRelease",
		SubjectNS: "ai-agents", SubjectName: "one", Workspace: "ws-a",
		RequestedBy: "0192author", ApprovalsRequired: 2, ExpiresAt: now.Add(24 * time.Hour),
		Object: bindObj,
	}); err != nil {
		t.Fatal(err)
	}
	g := &Gate{Engine: engine, Writer: audit.NewStore(), Approvals: svc, Now: func() time.Time { return now }}
	f := newConditionFake(t, conditionObject(map[string]any{
		"artifact": map[string]any{"digest": testDigest, "repository": testRepo},
	}))
	g.Conditions = conditionWriter(t, f.srv.URL)
	client := approvalClient(t, g, "0192human")
	res, err := client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{Workspace: "ws-a"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.DecideApproval(context.Background(),
		decideReq(res.Msg.Approvals[0].Id, "0192human", "approve", bindObjValue(t))); err != nil {
		t.Fatal(err)
	}
	if got, _ := svc.Store.List(); got[0].Status != approval.StatusPending {
		t.Fatalf("one approve of a 2-quorum must stay pending, got %s", got[0].Status)
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if f.putCount() > 0 {
			t.Fatalf("intermediate decide must stamp nothing, got %d puts", f.putCount())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestDeletingDetectsDeletionTimestamp pins the deletionTimestamp probe: only
// a non-empty RFC3339 string marks the reviewed object as being deleted.
func TestDeletingDetectsDeletionTimestamp(t *testing.T) {
	cases := []struct {
		name string
		obj  json.RawMessage
		want bool
	}{
		{"nil object", nil, false},
		{"no metadata", json.RawMessage(`{"spec":{}}`), false},
		{"no timestamp", json.RawMessage(`{"metadata":{"name":"one"}}`), false},
		{"null timestamp", json.RawMessage(`{"metadata":{"deletionTimestamp":null}}`), false},
		{"empty timestamp", json.RawMessage(`{"metadata":{"deletionTimestamp":""}}`), false},
		{"deleting", json.RawMessage(`{"metadata":{"deletionTimestamp":"2026-12-30T11:15:55Z"}}`), true},
		{"malformed", json.RawMessage(`not-json`), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := &Evaluation{Object: tc.obj}
			if got := ev.deleting(); got != tc.want {
				t.Fatalf("deleting() = %v, want %v", got, tc.want)
			}
		})
	}
}

// withDeletionTimestamp adds metadata.deletionTimestamp to an object body, the
// shape a delete of a finalized CR sends through admission as an UPDATE.
func withDeletionTimestamp(t *testing.T, obj json.RawMessage) json.RawMessage {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(obj, &m); err != nil {
		t.Fatal(err)
	}
	meta, _ := m["metadata"].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
		m["metadata"] = meta
	}
	meta["deletionTimestamp"] = "2026-12-30T11:15:55Z"
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestDeletingObjectSkipsAllowStamp pins that a delete-finalizer UPDATE still
// evaluates to the same verdict but schedules no condition stamp: the CR is
// gone before the async status PUT can land.
func TestDeletingObjectSkipsAllowStamp(t *testing.T) {
	g, _, _, _ := testGate(t)
	f := newConditionFake(t, conditionObject(map[string]any{
		"artifact": map[string]any{"digest": testDigest, "repository": testRepo},
	}))
	g.Conditions = conditionWriter(t, f.srv.URL)
	ev := bindEval(nil)
	ev.Operation = "UPDATE"
	ev.Object = withDeletionTimestamp(t, ev.Object)
	v, err := g.Admit(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow {
		t.Fatalf("verdict must still evaluate to allow, got %+v", v)
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if f.putCount() > 0 {
			t.Fatalf("deleting object must stamp nothing, got %d puts", f.putCount())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestDeletingObjectSkipsParkStampButBinds pins the bindApproval gate: the
// approval binding still lands on a delete-finalizer UPDATE, but the park
// stamp is skipped.
func TestDeletingObjectSkipsParkStampButBinds(t *testing.T) {
	g, _, svc := approvalBindingGate(t)
	f := newConditionFake(t, conditionObject(map[string]any{
		"artifact": map[string]any{"digest": testDigest, "repository": testRepo},
	}))
	g.Conditions = conditionWriter(t, f.srv.URL)
	ev := bindEval(nil)
	ev.Operation = "UPDATE"
	ev.Object = withDeletionTimestamp(t, ev.Object)
	v, err := g.Admit(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionRequireApproval {
		t.Fatalf("verdict must stay require-approval, got %+v", v)
	}
	list, _ := svc.Store.List()
	if len(list) != 1 || list[0].Status != approval.StatusPending {
		t.Fatalf("binding must still land pending, got %+v", list)
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if f.putCount() > 0 {
			t.Fatalf("deleting object must stamp nothing, got %d puts", f.putCount())
		}
		time.Sleep(5 * time.Millisecond)
	}
}
