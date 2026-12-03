package admission

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gate/internal/approval"
	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/policy"
)

// StubNamespaces is a fixed-table NamespaceSource; Err exercises the
// fail-closed posture (unresolved ⇒ non-sandbox).
type StubNamespaces struct {
	Class bool
	Err   error
	Asked []string
}

func (s *StubNamespaces) Sandbox(_ context.Context, namespace string) (bool, error) {
	s.Asked = append(s.Asked, namespace)
	if s.Err != nil {
		return false, s.Err
	}
	return s.Class, nil
}

// sandboxGate is approvalBindingGate re-engined with a namespace source.
func sandboxGate(t *testing.T, ns NamespaceSource) (*Gate, *audit.Store, *approval.Service) {
	t.Helper()
	g, store, svc := approvalBindingGate(t)
	g.Namespaces = ns
	return g, store, svc
}

// OQ-studio-10: a sandbox-class namespace skips the approval injection —
// the verdict is a plain allow, no approval is bound, and the row's
// evidence carries the class.
func TestSandboxAdmissionSkipsApproval(t *testing.T) {
	stub := &StubNamespaces{Class: true}
	g, store, svc := sandboxGate(t, stub)
	v, err := g.Admit(context.Background(), bindEval(nil))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionAllow {
		t.Fatalf("sandbox admission must skip the approval injection, got %+v", v)
	}
	if !equalIDs(v.RuleIDs, []string{"r.req"}) {
		t.Errorf("ruleIDs = %v, want the skipped approval rule named", v.RuleIDs)
	}
	if list, _ := svc.Store.List(); len(list) != 0 {
		t.Fatalf("no approval may be bound in sandbox context, got %d", len(list))
	}
	if rows := mustTail(t, store, 10); len(rows) != 1 {
		t.Fatalf("chain rows = %d, want only the decision row", len(rows))
	}
	d, err := store.ByID(v.DecisionID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Decision != audit.DecisionAllow {
		t.Fatalf("row decision = %s", d.Decision)
	}
	var evidence map[string]any
	if err := json.Unmarshal(d.Evidence, &evidence); err != nil {
		t.Fatal(err)
	}
	if evidence["namespaceClass"] != "sandbox" {
		t.Errorf("evidence must carry the sandbox class: %v", evidence)
	}
	if len(stub.Asked) != 1 || stub.Asked[0] != "ai-agents" {
		t.Errorf("class asked once for the subject namespace: %v", stub.Asked)
	}
}

// Baseline invariants still refuse under sandbox: an unpinned digest and
// a tombstoned digest deny exactly as in a normal namespace.
func TestSandboxAdmissionStillRefusesUnpinnedAndTombstoned(t *testing.T) {
	t.Run("unpinned digest", func(t *testing.T) {
		g, store, svc := sandboxGate(t, &StubNamespaces{Class: true})
		// Spec digest and pin annotation disagree (the wire shape of an
		// unpinned release): the digest-pinned baseline must deny even
		// under sandbox.
		ev := bindEval(nil)
		ev.SpecDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
		ev.Digest = ev.SpecDigest
		v, err := g.Admit(context.Background(), ev)
		if err != nil {
			t.Fatal(err)
		}
		if v.Decision != audit.DecisionDeny {
			t.Fatalf("want deny, got %+v", v)
		}
		if !containsStr(v.RuleIDs, policy.RuleDigestPinned) {
			t.Errorf("ruleIDs = %v, want the digest-pinned baseline", v.RuleIDs)
		}
		if list, _ := svc.Store.List(); len(list) != 0 {
			t.Fatalf("baseline denial must not bind an approval, got %d", len(list))
		}
		if rows := mustTail(t, store, 10); len(rows) != 1 {
			t.Fatalf("chain rows = %d, want only the denial row", len(rows))
		}
	})
	t.Run("tombstoned digest", func(t *testing.T) {
		g, _, svc := sandboxGate(t, &StubNamespaces{Class: true})
		rec := testGateRecords(t, g)
		rec.mu.Lock()
		r := rec.byKey["acme|"+testRepo+"|"+testDigest]
		r.Tombstoned = true
		r.PublishState = "policy-pending"
		rec.byKey["acme|"+testRepo+"|"+testDigest] = r
		rec.mu.Unlock()
		v, err := g.Admit(context.Background(), bindEval(nil))
		if err != nil {
			t.Fatal(err)
		}
		if v.Decision != audit.DecisionDeny {
			t.Fatalf("want deny, got %+v", v)
		}
		if !containsStr(v.RuleIDs, policy.RuleNotTombstoned) {
			t.Errorf("ruleIDs = %v, want the not-tombstoned baseline", v.RuleIDs)
		}
		if list, _ := svc.Store.List(); len(list) != 0 {
			t.Fatalf("baseline denial must not bind an approval, got %d", len(list))
		}
	})
}

// A non-sandbox class (stub false, resolution error, or nil source) is
// behavior-identical to pre-OQ-studio-10 Gate: require-approval binds an
// approval and the evidence carries no namespaceClass key.
func TestNonSandboxAdmissionUnchanged(t *testing.T) {
	cases := map[string]NamespaceSource{
		"stub-false":      &StubNamespaces{Class: false},
		"fail-closed":     &StubNamespaces{Err: errors.New("namespace api down")},
		"unconfigured":    nil,
		"non-sandbox-obj": &StubNamespaces{},
	}
	for name, ns := range cases {
		t.Run(name, func(t *testing.T) {
			g, store, svc := sandboxGate(t, ns)
			v, err := g.Admit(context.Background(), bindEval(nil))
			if err != nil {
				t.Fatal(err)
			}
			if v.Decision != audit.DecisionRequireApproval {
				t.Fatalf("want require-approval, got %+v", v)
			}
			list, _ := svc.Store.List()
			if len(list) != 1 {
				t.Fatalf("want exactly one bound approval, got %d", len(list))
			}
			d, err := store.ByID(v.DecisionID)
			if err != nil {
				t.Fatal(err)
			}
			var evidence map[string]any
			if err := json.Unmarshal(d.Evidence, &evidence); err != nil {
				t.Fatal(err)
			}
			if _, ok := evidence["namespaceClass"]; ok {
				t.Errorf("non-sandbox evidence must not carry a class key: %v", evidence)
			}
		})
	}
}

// The class is derived from the live Namespace object, never from the
// request object: a workload carrying the sandbox annotation in a
// non-sandbox namespace still binds its approval.
func TestSandboxClassNeverFromRequestObject(t *testing.T) {
	g, _, svc := sandboxGate(t, &StubNamespaces{Class: false})
	obj := bindObject(nil)
	var raw map[string]any
	if err := json.Unmarshal(obj, &raw); err != nil {
		t.Fatal(err)
	}
	meta := raw["metadata"].(map[string]any)
	meta["annotations"].(map[string]any)[SandboxNamespaceLabel] = "true"
	raw["metadata"] = meta
	out, _ := json.Marshal(raw)
	ev := bindEval(nil)
	ev.Object = out
	v, err := g.Admit(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionRequireApproval {
		t.Fatalf("workload-side label must not induce the skip, got %+v", v)
	}
	if list, _ := svc.Store.List(); len(list) != 1 {
		t.Fatalf("want exactly one bound approval, got %d", len(list))
	}
}

// testGateRecords re-exposes the records stub from testGate for mutation.
func testGateRecords(t *testing.T, g *Gate) *StubRecords {
	t.Helper()
	rec, ok := g.Records.(*StubRecords)
	if !ok {
		t.Fatal("records source is not the stub")
	}
	return rec
}

// KubeNamespaces resolves the class from the live Namespace object's
// labels; every non-200/-404 answer and every unparseable body fails
// closed to an error (never a silent sandbox).
func TestKubeNamespacesResolution(t *testing.T) {
	serve := func(t *testing.T, status int, body string) *KubeNamespaces {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		k, err := NewKubeNamespaces(srv.URL, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	labeled := `{"metadata":{"name":"wp-sbx-1","labels":{"weftplane.io/sandbox":"true"}}}`
	ctx := context.Background()

	t.Run("labeled namespace reads sandbox", func(t *testing.T) {
		k := serve(t, http.StatusOK, labeled)
		ok, err := k.Sandbox(ctx, "wp-sbx-1")
		if err != nil || !ok {
			t.Errorf("got %v, %v", ok, err)
		}
	})
	t.Run("unlabeled and wrong-value namespaces are not sandbox", func(t *testing.T) {
		for _, body := range []string{
			`{"metadata":{"name":"ai-agents","labels":{}}}`,
			`{"metadata":{"name":"ai-agents","labels":{"weftplane.io/sandbox":"TRUE"}}}`,
			`{"metadata":{"name":"ai-agents"}}`,
		} {
			k := serve(t, http.StatusOK, body)
			ok, err := k.Sandbox(ctx, "ai-agents")
			if err != nil || ok {
				t.Errorf("body %s: got %v, %v", body, ok, err)
			}
		}
	})
	t.Run("missing namespace is an answer, not an outage", func(t *testing.T) {
		k := serve(t, http.StatusNotFound, `{"kind":"Status"}`)
		ok, err := k.Sandbox(ctx, "gone")
		if err != nil || ok {
			t.Errorf("got %v, %v", ok, err)
		}
	})
	t.Run("server errors fail closed", func(t *testing.T) {
		k := serve(t, http.StatusForbidden, `{"kind":"Status"}`)
		ok, err := k.Sandbox(ctx, "ai-agents")
		if err == nil || ok {
			t.Errorf("got %v, %v — want an error", ok, err)
		}
	})
	t.Run("garbage body fails closed", func(t *testing.T) {
		k := serve(t, http.StatusOK, "not json")
		ok, err := k.Sandbox(ctx, "ai-agents")
		if err == nil || ok {
			t.Errorf("got %v, %v — want an error", ok, err)
		}
	})
	t.Run("invalid namespace refused before any HTTP call", func(t *testing.T) {
		k := serve(t, http.StatusOK, labeled)
		if _, err := k.Sandbox(ctx, "../secrets"); err == nil {
			t.Error("path traversal namespace accepted")
		}
	})
	t.Run("context deadline fails closed", func(t *testing.T) {
		k, err := NewKubeNamespaces("https://192.0.2.1:6443", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		cctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		ok, err := k.Sandbox(cctx, "ai-agents")
		if err == nil || ok {
			t.Errorf("got %v, %v — want an error", ok, err)
		}
	})
}

func equalIDs(a, b []string) bool {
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
