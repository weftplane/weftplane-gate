package audit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func approvalRow(reason string) *Decision {
	d := &Decision{
		EvalPoint:     EvalApproval,
		Decision:      DecisionAllow,
		RuleIDs:       []string{},
		PolicyIDs:     []string{},
		PolicySetHash: []byte{0x01, 0x02},
		Severity:      "medium",
		RequestID:     "0192req",
		SubjectKind:   "AgentRelease",
		SubjectNS:     "ai-agents",
		SubjectName:   "one",
		WorkspaceID:   "ws-a",
		PrincipalID:   "0192human",
		Evidence:      []byte(`{"approvalId":"0192appr","transition":` + quote(reason) + `,"boundDecisionId":"0192dec","changeDigest":"sha256:ab"}`),
		Reason:        reason,
	}
	d.ID = "0192row-" + reason
	d.Time = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	return d
}

func quote(s string) string { return `"` + s + `"` }

// failingSink fails every delivery of failID (until it is cleared) and
// records every attempt — the at-least-once harness.
type failingSink struct {
	failID   string
	attempts []string // event ids attempted
}

func (f *failingSink) Deliver(_ context.Context, e *CloudEvent) error {
	f.attempts = append(f.attempts, e.ID)
	if e.ID == f.failID {
		return errors.New("sink down")
	}
	return nil
}

func TestApprovalEventMapsReasonsToCatalogTypes(t *testing.T) {
	cases := map[string]string{
		ReasonApprovalPending: TypeApprovalRequested,
		ReasonApprovalDecided: TypeApprovalDecided,
		ReasonApprovalExpired: TypeApprovalExpired,
		ReasonApprovalVoid:    "", // supersede rides the new bind's requested
		ReasonFailClosedAudit: "", // non-approval eval points export nothing
	}
	for reason, want := range cases {
		e, ok := ApprovalEvent(EventSource, approvalRow(reason))
		if want == "" {
			if ok {
				t.Fatalf("reason %s must export no event", reason)
			}
			continue
		}
		if !ok || e.Type != want {
			t.Fatalf("reason %s: want %s, got ok=%v type=%s", reason, want, ok, e.Type)
		}
	}
}

func TestApprovalEventEnvelope(t *testing.T) {
	e, ok := ApprovalEvent(EventSource, approvalRow(ReasonApprovalDecided))
	if !ok {
		t.Fatal("decided row must export")
	}
	if e.SpecVersion != "1.0" || e.ID != "0192row-"+ReasonApprovalDecided {
		t.Fatalf("envelope identity wrong: %+v", e)
	}
	if e.WefEventVersion != WefEventVersion {
		t.Fatalf("D-core-04 extension attribute missing: %+v", e)
	}
	if e.DataSchema != EventSchemaBase+TypeApprovalDecided+"/1.json" {
		t.Fatalf("dataschema wrong: %s", e.DataSchema)
	}
	if e.DataContentType != "application/json" {
		t.Fatalf("datacontenttype wrong: %s", e.DataContentType)
	}
	if got := e.Time; got != "2026-11-21T12:00:00Z" {
		t.Fatalf("time must be the row's UTC time, got %s", got)
	}
	data, ok := e.Data.(map[string]any)
	if !ok {
		t.Fatal("data must be a map")
	}
	if data["approvalId"] != "0192appr" || data["boundDecisionId"] != "0192dec" || data["changeDigest"] != "sha256:ab" {
		t.Fatalf("evidence extras must ride the data: %v", data)
	}
	if data["principal"] != "0192human" {
		t.Fatalf("principal must ride the data: %v", data)
	}
}

// TestForwarderAtLeastOnce pins the cursor discipline: a failed delivery
// stalls the tail (no skip), a retry re-delivers the identical id, and
// non-approval rows are passed over without stalling anything behind them.
func TestForwarderAtLeastOnce(t *testing.T) {
	chain := NewStore()
	mustAppend(t, chain, approvalRow(ReasonFailClosedAudit)) // eval row: skipped
	mustAppend(t, chain, approvalRow(ReasonApprovalPending)) // requested
	mustAppend(t, chain, approvalRow(ReasonApprovalDecided)) // decided

	sink := &failingSink{failID: "0192row-" + ReasonApprovalPending}
	fwd := &Forwarder{Cursor: NewMemoryCursor(chain), Sink: sink, Source: EventSource}

	if n := fwd.Tick(); n != 0 {
		t.Fatalf("failed sink must deliver nothing, got %d", n)
	}
	if len(sink.attempts) != 1 || sink.attempts[0] != "0192row-"+ReasonApprovalPending {
		t.Fatalf("must stall on the first approval row, attempts %v", sink.attempts)
	}

	sink.failID = ""
	if n := fwd.Tick(); n != 2 {
		t.Fatalf("recovered tick must deliver both approval rows, got %d", n)
	}
	want := []string{"0192row-" + ReasonApprovalPending, "0192row-" + ReasonApprovalDecided}
	for i, id := range want {
		if sink.attempts[1+i] != id {
			t.Fatalf("attempt %d: want %s, got %s", 1+i, id, sink.attempts[1+i])
		}
	}
	// The retry carried the identical id — the at-least-once dedupe key.
	if sink.attempts[0] != sink.attempts[1] {
		t.Fatalf("retry must re-deliver the identical envelope id: %v", sink.attempts)
	}
	if n := fwd.Tick(); n != 0 {
		t.Fatalf("drained tail must deliver nothing, got %d", n)
	}
}

// TestForwarderStallsBehindFailure pins ordering: rows behind a deferral
// wait; they are not reordered or dropped.
func TestForwarderStallsBehindFailure(t *testing.T) {
	chain := NewStore()
	for _, r := range []string{ReasonApprovalPending, ReasonApprovalDecided, ReasonApprovalExpired} {
		mustAppend(t, chain, approvalRow(r))
	}
	sink := &failingSink{failID: "0192row-" + ReasonApprovalDecided}
	fwd := &Forwarder{Cursor: NewMemoryCursor(chain), Sink: sink, Source: EventSource}
	if n := fwd.Tick(); n != 1 { // pending delivered, decided defers
		t.Fatalf("want 1 delivered before the deferral, got %d", n)
	}
	sink.failID = ""
	if n := fwd.Tick(); n != 2 {
		t.Fatalf("resume must deliver decided+expired in order, got %d", n)
	}
	if sink.attempts[2] != "0192row-"+ReasonApprovalDecided || sink.attempts[3] != "0192row-"+ReasonApprovalExpired {
		t.Fatalf("order violated: %v", sink.attempts)
	}
}

func TestHTTPSinkPostsStructuredMode(t *testing.T) {
	var gotType, gotContentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotContentType = r.Header.Get("Content-Type")
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		gotType = extractJSONField(buf[:n], `"type":`)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	sink := &HTTPSink{URL: srv.URL}
	e, _ := ApprovalEvent(EventSource, approvalRow(ReasonApprovalExpired))
	if err := sink.Deliver(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if gotContentType != "application/cloudevents+json" {
		t.Fatalf("structured mode content type wrong: %s", gotContentType)
	}
	if !strings.Contains(gotType, TypeApprovalExpired) {
		t.Fatalf("envelope type missing on the wire: %s", gotType)
	}
}

func extractJSONField(body []byte, marker string) string {
	i := strings.Index(string(body), marker)
	if i < 0 {
		return ""
	}
	rest := string(body[i+len(marker):])
	j := strings.Index(rest, `"`)
	if j < 0 {
		return ""
	}
	k := strings.Index(rest[j+1:], `"`)
	if k < 0 {
		return ""
	}
	return rest[j+1 : j+1+k]
}

func mustAppend(t *testing.T, chain *Store, d *Decision) {
	t.Helper()
	if err := chain.Append(d); err != nil {
		t.Fatal(err)
	}
}
