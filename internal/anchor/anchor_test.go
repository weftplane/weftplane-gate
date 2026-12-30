package anchor_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gate/internal/anchor"
	"github.com/weftplane/weftplane-gate/internal/audit"
)

type capturedEvents struct {
	mu     sync.Mutex
	events []*audit.CloudEvent
}

func (c *capturedEvents) Deliver(ctx context.Context, e *audit.CloudEvent) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
	return nil
}

func (c *capturedEvents) snapshot() []*audit.CloudEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*audit.CloudEvent(nil), c.events...)
}

func testDecision(id string, at time.Time) *audit.Decision {
	hash := make([]byte, 32)
	for i := range hash {
		hash[i] = 0xab
	}
	return &audit.Decision{
		ID: id, Time: at, EvalPoint: audit.EvalDeployAdmission,
		Decision: audit.DecisionAllow, RuleIDs: []string{"r.req"}, PolicyIDs: []string{"gate.baseline.x"},
		PolicySetHash: hash, Severity: "high", RequestID: "req-1",
		SubjectKind: "AgentRelease", SubjectNS: "ai-agents", SubjectName: "sre-prod",
		ArtifactDigest: "sha256:" + strings.Repeat("ab", 32), WorkspaceID: "ws", PrincipalID: "0192author",
		Evidence: []byte(`{"cosign":"verified"}`), Reason: audit.ReasonBaseline,
	}
}

func TestFileSinkAppendReceipt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "anchors.jsonl")
	sink := &anchor.FileSink{Path: path}
	a := &audit.Anchor{HeadID: audit.ZeroHeadID, HeadHash: audit.GenesisHash, HeadLength: 0, AnchoredAt: time.Unix(1700000000, 0).UTC()}
	r1, err := sink.Publish(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	var rcpt struct {
		Path   string `json:"path"`
		Offset int64  `json:"offset"`
		Length int    `json:"length"`
	}
	if err := json.Unmarshal(r1, &rcpt); err != nil {
		t.Fatalf("receipt %s: %v", r1, err)
	}
	if rcpt.Path != path || rcpt.Offset != 0 || rcpt.Length == 0 {
		t.Fatalf("receipt = %+v", rcpt)
	}
	a2 := &audit.Anchor{HeadID: audit.ZeroHeadID, HeadHash: audit.GenesisHash, HeadLength: 1, AnchoredAt: time.Unix(1700003600, 0).UTC()}
	r2, err := sink.Publish(context.Background(), a2)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(r2, &rcpt); err != nil {
		t.Fatal(err)
	}
	if rcpt.Offset == 0 {
		t.Fatalf("second anchor offset = %d, want > 0", rcpt.Offset)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatal(err)
	}
	if entry["headHash"] != a.HeadHashString() || entry["headLength"] != float64(0) {
		t.Fatalf("file entry = %v", entry)
	}

	if _, err := (&anchor.FileSink{}).Publish(context.Background(), a); err == nil {
		t.Fatal("empty path must fail")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sink.Publish(ctx, a); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled publish err = %v", err)
	}
}

func TestHTTPSinkPublishAndFailures(t *testing.T) {
	var gotAuth string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected request %s %s %s", r.Method, r.URL.Path, r.Header.Get("Content-Type"))
		}
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode: %v", err)
		}
		if r.URL.Path == "/bad" {
			http.Error(w, "nope", http.StatusInternalServerError)
			return
		}
		if r.URL.Path == "/text" {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		_, _ = w.Write([]byte(`{"receiptId":"r-1"}`))
	}))
	defer srv.Close()

	a := &audit.Anchor{HeadHash: audit.GenesisHash, HeadLength: 0, AnchoredAt: time.Unix(1700000000, 0).UTC()}
	sink := &anchor.HTTPSink{URL: srv.URL + "/anchor", Token: "tok-123", Client: srv.Client()}
	receipt, err := sink.Publish(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if string(receipt) != `{"receiptId":"r-1"}` {
		t.Fatalf("receipt = %s", receipt)
	}
	if gotAuth != "Bearer tok-123" {
		t.Fatalf("auth = %q", gotAuth)
	}
	if gotBody["headHash"] != a.HeadHashString() || gotBody["headLength"] != float64(0) {
		t.Fatalf("body = %v", gotBody)
	}

	textSink := &anchor.HTTPSink{URL: srv.URL + "/text", Client: srv.Client()}
	receipt, err = textSink.Publish(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	var wrapped map[string]any
	if err := json.Unmarshal(receipt, &wrapped); err != nil || wrapped["status"] != float64(201) || wrapped["body"] != "ok\n" {
		t.Fatalf("wrapped receipt = %s, %v", receipt, err)
	}
	badSink := &anchor.HTTPSink{URL: srv.URL + "/bad", Client: srv.Client()}
	if _, err := badSink.Publish(context.Background(), a); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("non-2xx err = %v", err)
	}
	if _, err := (&anchor.HTTPSink{}).Publish(context.Background(), a); err == nil {
		t.Fatal("empty URL must fail")
	}
}

func TestMemorySink(t *testing.T) {
	sink := &anchor.MemorySink{}
	a := &audit.Anchor{HeadHash: append([]byte(nil), audit.GenesisHash...), HeadLength: 3, AnchoredAt: time.Unix(1, 0)}
	r, err := sink.Publish(context.Background(), a)
	if err != nil || string(r) != `{"seq":1}` {
		t.Fatalf("publish = %s, %v", r, err)
	}
	a.HeadHash[0] ^= 0xff
	if len(sink.Entries) != 1 || sink.Entries[0].HeadHash[0] == a.HeadHash[0] {
		t.Fatal("memory sink must copy the anchor")
	}
	sink.Err = errors.New("sink down")
	if _, err := sink.Publish(context.Background(), a); !errors.Is(err, sink.Err) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunnerAnchorAndHeadAge(t *testing.T) {
	base := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	store := audit.NewStore()
	now := base.Add(30 * time.Minute)
	r := &anchor.Runner{Store: store, Sink: &anchor.MemorySink{}, Now: func() time.Time { return now }}
	if age := r.HeadAgeSeconds(); age != 0 {
		t.Fatalf("empty chain age = %v, want 0", age)
	}

	d := testDecision("01920000-0000-0000-0000-000000000401", base)
	if err := store.Append(d); err != nil {
		t.Fatal(err)
	}
	if age := r.HeadAgeSeconds(); age != (30 * time.Minute).Seconds() {
		t.Fatalf("unanchored age = %v, want 1800", age)
	}
	a, err := r.Anchor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if a.HeadLength != 1 || string(a.HeadHash) != string(d.EntryHash) || a.Sink != "memory" || a.HeadID != d.ID {
		t.Fatalf("anchor = %+v", a)
	}
	latest, err := store.LatestAnchor()
	if err != nil || latest.ID != a.ID || string(latest.Receipt) != `{"seq":1}` {
		t.Fatalf("stored anchor = %+v, %v", latest, err)
	}
	if age := r.HeadAgeSeconds(); age != 0 {
		t.Fatalf("fresh anchor age = %v", age)
	}

	now = base.Add(30*time.Minute + 10*time.Minute)
	if age := r.HeadAgeSeconds(); age != (10 * time.Minute).Seconds() {
		t.Fatalf("anchor age = %v, want 600", age)
	}

	failSink := &anchor.MemorySink{Err: errors.New("boom")}
	r.Sink = failSink
	if _, err := r.Anchor(context.Background()); err == nil {
		t.Fatal("sink failure must fail Anchor")
	}
	if n, _ := store.ListAnchors(10); len(n) != 1 {
		t.Fatalf("failed publish must not store an anchor, got %d", len(n))
	}
}

type failingAnchorStore struct {
	audit.ChainLedger
	err error
}

func (f failingAnchorStore) LatestAnchor() (*audit.Anchor, error) { return nil, f.err }

func TestRunnerFreshnessFailsClosedOnStoreError(t *testing.T) {
	r := &anchor.Runner{
		Store: failingAnchorStore{ChainLedger: audit.NewStore(), err: errors.New("datastore down")},
		Sink:  &anchor.MemorySink{},
	}
	if err := r.CheckFreshness(); err == nil {
		t.Fatal("freshness must fail closed when the anchor store errors")
	}
	if age := r.HeadAgeSeconds(); !math.IsNaN(age) {
		t.Fatalf("metric age on store error = %v, want NaN", age)
	}
}

func TestRunnerFreshnessWindow(t *testing.T) {
	base := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	store := audit.NewStore()
	now := base
	def := &anchor.Runner{Store: store, Sink: &anchor.MemorySink{}, Now: func() time.Time { return now }}
	if def.Window() != 26*time.Hour {
		t.Fatalf("default window = %s, want 26h (24h interval + 2h grace)", def.Window())
	}
	r := &anchor.Runner{Store: store, Sink: &anchor.MemorySink{}, Now: func() time.Time { return now }, Interval: 10 * time.Minute, Grace: 5 * time.Minute}
	if r.Window() != 15*time.Minute {
		t.Fatalf("window = %s", r.Window())
	}
	if err := r.CheckFreshness(); err != nil {
		t.Fatalf("empty chain must pass freshness: %v", err)
	}
	if err := store.Append(testDecision("01920000-0000-0000-0000-000000000402", base)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Anchor(context.Background()); err != nil {
		t.Fatal(err)
	}
	now = base.Add(15 * time.Minute)
	if err := r.CheckFreshness(); err != nil {
		t.Fatalf("age at window edge = %v", err)
	}
	now = base.Add(15*time.Minute + time.Second)
	if err := r.CheckFreshness(); err == nil {
		t.Fatal("age past window must fail closed")
	}

	r.Grace = 48 * time.Hour
	if r.Window() != 10*time.Minute+anchor.MaxGrace {
		t.Fatalf("grace must be capped at MaxGrace, window = %s", r.Window())
	}
	now = base.Add(10*time.Minute + anchor.MaxGrace)
	if err := r.CheckFreshness(); err != nil {
		t.Fatalf("capped window edge = %v", err)
	}
	now = base.Add(10*time.Minute + anchor.MaxGrace + time.Second)
	if err := r.CheckFreshness(); err == nil {
		t.Fatal("age beyond capped window must fail")
	}
}

func TestRunnerVerificationAlerts(t *testing.T) {
	store := audit.NewStore()
	d := testDecision("01920000-0000-0000-0000-000000000403", time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC))
	if err := store.Append(d); err != nil {
		t.Fatal(err)
	}
	events := &capturedEvents{}
	var failures []string
	r := &anchor.Runner{
		Store: store, Sink: &anchor.MemorySink{}, Events: events, Source: "weftplane://gate/test",
		OnVerificationFailure: func(kind string, err error) { failures = append(failures, kind) },
	}
	if err := r.VerifyTail(context.Background()); err != nil {
		t.Fatalf("clean tail: %v", err)
	}
	if err := r.VerifyFull(context.Background()); err != nil {
		t.Fatalf("clean full: %v", err)
	}
	if len(events.snapshot()) != 0 || len(failures) != 0 {
		t.Fatalf("clean verification emitted alerts: %d %v", len(events.snapshot()), failures)
	}

	got, err := store.ByID(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	got.EntryHash = []byte(strings.Repeat("\x01", 32))
	if err := r.VerifyTail(context.Background()); err == nil {
		t.Fatal("tampered tail must fail")
	}
	if err := r.VerifyFull(context.Background()); err == nil {
		t.Fatal("tampered full must fail")
	}
	if len(failures) != 2 || failures[0] != "verify_tail" || failures[1] != "verify_full" {
		t.Fatalf("failure callbacks = %v", failures)
	}
	evs := events.snapshot()
	if len(evs) != 2 {
		t.Fatalf("alert events = %d, want 2", len(evs))
	}
	for _, ev := range evs {
		if ev.Type != audit.TypeAuditVerificationFailed || ev.Source != "weftplane://gate/test" || ev.WefEventVersion != 1 || ev.ID == "" || ev.Time == "" {
			t.Fatalf("event = %+v", ev)
		}
	}
}

func TestListAnchorStatuses(t *testing.T) {
	base := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	store := audit.NewStore()
	d1 := testDecision("01920000-0000-0000-0000-000000000404", base)
	d2 := testDecision("01920000-0000-0000-0000-000000000405", base.Add(time.Hour))
	for _, d := range []*audit.Decision{d1, d2} {
		if err := store.Append(d); err != nil {
			t.Fatal(err)
		}
	}
	a1 := &audit.Anchor{AnchoredAt: base.Add(time.Minute), HeadID: d1.ID, HeadHash: d1.EntryHash, HeadLength: 1, Sink: "memory"}
	a2 := &audit.Anchor{AnchoredAt: base.Add(2 * time.Minute), HeadID: d2.ID, HeadHash: d2.EntryHash, HeadLength: 2, Sink: "memory", Receipt: json.RawMessage(`{"seq":2}`)}
	a3 := &audit.Anchor{AnchoredAt: base.Add(3 * time.Minute), HeadID: d2.ID, HeadHash: []byte(strings.Repeat("\x09", 32)), HeadLength: 2, Sink: "memory"}
	for _, a := range []*audit.Anchor{a1, a2, a3} {
		if err := store.InsertAnchor(a); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.PruneDecisionsBefore(context.Background(), d2.Time); err != nil {
		t.Fatal(err)
	}

	list, err := anchor.List(store, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].ID != a3.ID || list[1].ID != a2.ID || list[2].ID != a1.ID {
		t.Fatalf("order = %+v", list)
	}
	if !list[0].Verifiable || list[0].Verified || list[0].VerificationError == "" {
		t.Fatalf("mismatched anchor status = %+v", list[0])
	}
	if !list[1].Verifiable || !list[1].Verified || list[1].VerificationError != "" || string(list[1].Receipt) != `{"seq":2}` {
		t.Fatalf("verified anchor status = %+v", list[1])
	}
	if list[2].Verifiable || list[2].Verified || list[2].VerificationError != "" {
		t.Fatalf("pruned anchor status = %+v", list[2])
	}
	limited, err := anchor.List(store, 1)
	if err != nil || len(limited) != 1 || limited[0].ID != a3.ID {
		t.Fatalf("limited list = %+v, %v", limited, err)
	}
}

type fullScanStore struct {
	audit.ChainLedger
	ch chan struct{}
}

func (f fullScanStore) Verify() error {
	select {
	case f.ch <- struct{}{}:
	default:
	}
	return nil
}

func TestRunnerRunRunsFullScanOnStart(t *testing.T) {
	store := fullScanStore{ChainLedger: audit.NewStore(), ch: make(chan struct{}, 1)}
	r := &anchor.Runner{
		Store: store, Sink: &anchor.MemorySink{},
		Interval: time.Hour, Retry: time.Hour, TailEvery: time.Hour, FullEvery: time.Hour,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	select {
	case <-store.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not execute a full scan on leader start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not exit on cancel")
	}
}

func TestRunnerRunAnchorsAndRetries(t *testing.T) {
	store := audit.NewStore()
	sink := &anchor.MemorySink{}
	r := &anchor.Runner{Store: store, Sink: sink, Interval: 20 * time.Millisecond, Retry: 5 * time.Millisecond, TailEvery: 10 * time.Millisecond, FullEvery: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := store.LatestAnchor(); err == nil {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not exit on cancel")
	}
	if _, err := store.LatestAnchor(); err != nil {
		t.Fatalf("Run did not anchor: %v", err)
	}

	failStore := audit.NewStore()
	failSink := &anchor.MemorySink{Err: errors.New("sink unavailable")}
	failures := make(chan string, 100)
	r2 := &anchor.Runner{
		Store: failStore, Sink: failSink, Interval: time.Hour, Retry: 5 * time.Millisecond, TailEvery: time.Hour, FullEvery: time.Hour,
		OnVerificationFailure: func(kind string, err error) { failures <- kind },
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() { r2.Run(ctx2); close(done2) }()
	select {
	case kind := <-failures:
		if kind != "anchor" {
			t.Fatalf("failure kind = %q", kind)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not report anchor failure")
	}
	cancel2()
	select {
	case <-done2:
	case <-time.After(time.Second):
		t.Fatal("failing Run did not exit on cancel")
	}
}
