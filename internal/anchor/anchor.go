// Package anchor runs the §4.2 nightly audit-chain anchoring job and the
// hourly/weekly chain verifier. Anchors are produced only by the elected
// leader; the stored receipt lives in gate.audit_anchors alongside the
// (head_hash, head_length) pair, and a failed anchor or verifier run alerts
// through Core's event hub (io.weftplane.audit.verification_failed).
package anchor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/weftplane/weftplane-gate/internal/audit"
)

const (
	DefaultInterval      = 24 * time.Hour
	DefaultRetryInterval = 15 * time.Minute
	// DefaultGrace gives the gate_audit_chain_head_age > 26h alert shape:
	// nightly interval 24h + 2h grace.
	DefaultGrace     = 2 * time.Hour
	DefaultTailEvery = time.Hour
	DefaultTailSize  = 10000
	DefaultFullEvery = 7 * 24 * time.Hour
	// MaxGrace bounds the operator-configurable grace window (§4.2).
	MaxGrace = 24 * time.Hour
)

// Sink is an append-only external anchor target. Publish records
// (head_hash, head_length) and returns the sink receipt stored with the
// anchor row.
type Sink interface {
	Publish(ctx context.Context, a *audit.Anchor) (json.RawMessage, error)
}

// FileSink appends one JSON line per anchor to a local write-once file — the
// air-gap profile's local sink (§6.8).
type FileSink struct {
	Path string
}

func (f *FileSink) Publish(ctx context.Context, a *audit.Anchor) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.Path == "" {
		return nil, errors.New("anchor: file sink path is empty")
	}
	fh, err := os.OpenFile(f.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("anchor: open file sink: %w", err)
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return nil, fmt.Errorf("anchor: stat file sink: %w", err)
	}
	line, err := json.Marshal(map[string]any{
		"headId":     a.HeadID,
		"headHash":   a.HeadHashString(),
		"headLength": a.HeadLength,
		"anchoredAt": a.AnchoredAt.UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return nil, err
	}
	line = append(line, '\n')
	if _, err := fh.Write(line); err != nil {
		return nil, fmt.Errorf("anchor: write file sink: %w", err)
	}
	if err := fh.Sync(); err != nil {
		return nil, fmt.Errorf("anchor: sync file sink: %w", err)
	}
	receipt, err := json.Marshal(map[string]any{"path": f.Path, "offset": st.Size(), "length": len(line)})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

// HTTPSink POSTs the anchor tuple to an append-only HTTP sink and stores the
// response body as the receipt.
type HTTPSink struct {
	URL    string
	Token  string
	Client *http.Client
}

func (h *HTTPSink) Publish(ctx context.Context, a *audit.Anchor) (json.RawMessage, error) {
	if h.URL == "" {
		return nil, errors.New("anchor: http sink url is empty")
	}
	body, err := json.Marshal(map[string]any{
		"headId":     a.HeadID,
		"headHash":   a.HeadHashString(),
		"headLength": a.HeadLength,
		"anchoredAt": a.AnchoredAt.UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return nil, err
	}
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("anchor: http sink: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("anchor: http sink responded %s", resp.Status)
	}
	if len(bytes.TrimSpace(raw)) > 0 && json.Valid(raw) {
		return json.RawMessage(append([]byte(nil), raw...)), nil
	}
	receipt, err := json.Marshal(map[string]any{"status": resp.StatusCode, "body": string(raw)})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

// MemorySink is an in-process sink for tests.
type MemorySink struct {
	mu      sync.Mutex
	Entries []*audit.Anchor
	Err     error
}

func (m *MemorySink) Publish(ctx context.Context, a *audit.Anchor) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m.Err != nil {
		return nil, m.Err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *a
	c.HeadHash = append([]byte(nil), a.HeadHash...)
	m.Entries = append(m.Entries, &c)
	return json.RawMessage(fmt.Sprintf(`{"seq":%d}`, len(m.Entries))), nil
}

// Runner drives anchoring and verification on the elected leader.
type Runner struct {
	Store     audit.ChainLedger
	Sink      Sink
	Events    audit.Sink
	Source    string
	Now       func() time.Time
	Interval  time.Duration
	Retry     time.Duration
	Grace     time.Duration
	TailEvery time.Duration
	TailSize  int
	FullEvery time.Duration
	Log       func(msg string, err error)
	// OnVerificationFailure is called on every anchor or verifier failure
	// (main increments gate_audit_verification_failures_total there).
	OnVerificationFailure func(kind string, err error)
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) interval() time.Duration {
	if r.Interval <= 0 {
		return DefaultInterval
	}
	return r.Interval
}

func (r *Runner) retry() time.Duration {
	if r.Retry <= 0 {
		return DefaultRetryInterval
	}
	return r.Retry
}

func (r *Runner) grace() time.Duration {
	g := r.Grace
	if g <= 0 {
		g = DefaultGrace
	}
	if g > MaxGrace {
		g = MaxGrace
	}
	return g
}

func (r *Runner) tailEvery() time.Duration {
	if r.TailEvery <= 0 {
		return DefaultTailEvery
	}
	return r.TailEvery
}

func (r *Runner) tailSize() int {
	if r.TailSize <= 0 {
		return DefaultTailSize
	}
	return r.TailSize
}

func (r *Runner) fullEvery() time.Duration {
	if r.FullEvery <= 0 {
		return DefaultFullEvery
	}
	return r.FullEvery
}

func (r *Runner) logf(msg string, err error) {
	if r.Log != nil {
		r.Log(msg, err)
	}
}

// Anchor captures the current chain head, publishes it to the sink, and
// stores the anchor row with the sink receipt.
func (r *Runner) Anchor(ctx context.Context) (*audit.Anchor, error) {
	head, err := r.Store.HeadPtr()
	if err != nil {
		return nil, fmt.Errorf("anchor: head: %w", err)
	}
	at := r.now().UTC().Truncate(time.Microsecond)
	a := &audit.Anchor{
		AnchoredAt: at,
		HeadID:     head.ID,
		HeadHash:   append([]byte(nil), head.Hash...),
		HeadLength: head.Length,
		Sink:       sinkName(r.Sink),
	}
	receipt, err := r.Sink.Publish(ctx, a)
	if err != nil {
		return nil, fmt.Errorf("anchor: publish: %w", err)
	}
	a.Receipt = receipt
	if err := r.Store.InsertAnchor(a); err != nil {
		return nil, fmt.Errorf("anchor: store: %w", err)
	}
	return a, nil
}

func sinkName(s Sink) string {
	switch v := s.(type) {
	case *HTTPSink:
		if v.URL != "" {
			return "http:" + v.URL
		}
		return "http"
	case *FileSink:
		if v.Path != "" {
			return "file:" + v.Path
		}
		return "file"
	default:
		return "memory"
	}
}

// Window is the admission grace window after which a stale anchor fails
// admission closed: anchor interval plus the bounded grace (<=24h).
func (r *Runner) Window() time.Duration {
	return r.interval() + r.grace()
}

// headAge reports the age feeding gate_audit_chain_head_age: time since the
// newest anchor, or since the oldest retained decision before any anchor
// exists, or 0 on an empty chain.
func (r *Runner) headAge() (time.Duration, error) {
	latest, err := r.Store.LatestAnchor()
	if err == nil {
		age := r.now().Sub(latest.AnchoredAt)
		if age < 0 {
			age = 0
		}
		return age, nil
	}
	if !errors.Is(err, audit.ErrNoAnchor) {
		return 0, fmt.Errorf("audit: latest anchor: %w", err)
	}
	first, ok, err := r.Store.FirstDecisionTime()
	if err != nil {
		return 0, fmt.Errorf("audit: first decision time: %w", err)
	}
	if !ok {
		return 0, nil
	}
	age := r.now().Sub(first)
	if age < 0 {
		age = 0
	}
	return age, nil
}

// HeadAgeSeconds reports the age feeding gate_audit_chain_head_age; store
// errors surface as NaN rather than a misleadingly fresh zero.
func (r *Runner) HeadAgeSeconds() float64 {
	age, err := r.headAge()
	if err != nil {
		return math.NaN()
	}
	return age.Seconds()
}

// CheckFreshness fails admission closed once the head has gone unanchored
// past the bounded grace window (§4.2); store errors also fail closed.
func (r *Runner) CheckFreshness() error {
	age, err := r.headAge()
	if err != nil {
		return err
	}
	if age <= r.Window() {
		return nil
	}
	return fmt.Errorf("audit head unanchored for %s (window %s)", age.Round(time.Second), r.Window())
}

// VerifyTail runs the hourly incremental verifier over the newest tailSize
// rows and alerts on failure.
func (r *Runner) VerifyTail(ctx context.Context) error {
	if err := r.Store.VerifyTail(r.tailSize()); err != nil {
		r.fail(ctx, "verify_tail", err)
		return err
	}
	return nil
}

// VerifyFull runs the full-chain verifier and alerts on failure.
func (r *Runner) VerifyFull(ctx context.Context) error {
	if err := r.Store.Verify(); err != nil {
		r.fail(ctx, "verify_full", err)
		return err
	}
	return nil
}

func (r *Runner) fail(ctx context.Context, kind string, err error) {
	if err == nil {
		return
	}
	r.logf("audit "+kind+" verification failed", err)
	if r.OnVerificationFailure != nil {
		r.OnVerificationFailure(kind, err)
	}
	if r.Events != nil {
		src := r.Source
		if src == "" {
			src = audit.EventSource
		}
		ev := audit.AuditEvent(src, audit.TypeAuditVerificationFailed, "", r.now(), map[string]any{
			"kind":  kind,
			"error": err.Error(),
		})
		if derr := r.Events.Deliver(ctx, ev); derr != nil {
			r.logf("audit verification_failed event deferred", derr)
		}
	}
}

// Run is the leader-only background loop: anchor on schedule (retrying on
// the retry interval after a failure), verify the tail hourly and the full
// chain weekly. It returns when ctx is done.
func (r *Runner) Run(ctx context.Context) {
	tick := 15 * time.Minute
	for _, d := range []time.Duration{r.retry(), r.interval(), r.tailEvery(), r.fullEvery()} {
		if d > 0 && d < tick {
			tick = d
		}
	}
	timer := time.NewTicker(tick)
	defer timer.Stop()

	interval := r.interval()
	nextAnchor := r.now()
	if latest, err := r.Store.LatestAnchor(); err == nil {
		if due := latest.AnchoredAt.Add(interval); due.After(nextAnchor) {
			nextAnchor = due
		}
	}
	nextTail := r.now()
	// Full scan on leader start, then weekly, so leader churn cannot starve it.
	nextFull := r.now()
	runDue := func() {
		if ctx.Err() != nil {
			return
		}
		now := r.now()
		if !now.Before(nextFull) {
			_ = r.VerifyFull(ctx)
			nextFull = now.Add(r.fullEvery())
		} else if !now.Before(nextTail) {
			_ = r.VerifyTail(ctx)
			nextTail = now.Add(r.tailEvery())
		}
		if !now.Before(nextAnchor) {
			if _, err := r.Anchor(ctx); err != nil {
				r.fail(ctx, "anchor", err)
				nextAnchor = now.Add(r.retry())
			} else {
				nextAnchor = now.Add(interval)
			}
		}
	}
	runDue()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		runDue()
	}
}

// Status is the read projection of an anchor with its on-read verification
// result against the retained chain.
type Status struct {
	ID                string          `json:"id"`
	AnchoredAt        time.Time       `json:"anchoredAt"`
	HeadID            string          `json:"headId"`
	HeadHash          string          `json:"headHash"`
	HeadLength        int64           `json:"headLength"`
	Sink              string          `json:"sink"`
	Receipt           json.RawMessage `json:"receipt,omitempty"`
	Verifiable        bool            `json:"verifiable"`
	Verified          bool            `json:"verified"`
	VerificationError string          `json:"verificationError,omitempty"`
}

// List returns anchors newest-first with each verified against the local
// retained chain (pruned heads report verifiable=false rather than failing).
func List(store audit.ChainLedger, limit int) ([]Status, error) {
	anchors, err := store.ListAnchors(limit)
	if err != nil {
		return nil, err
	}
	out := make([]Status, 0, len(anchors))
	for _, a := range anchors {
		verifiable, verr := audit.VerifyAnchorOnRead(store, a)
		st := Status{
			ID:         a.ID,
			AnchoredAt: a.AnchoredAt,
			HeadID:     a.HeadID,
			HeadHash:   a.HeadHashString(),
			HeadLength: a.HeadLength,
			Sink:       a.Sink,
			Receipt:    a.Receipt,
			Verifiable: verifiable,
			Verified:   verifiable && verr == nil,
		}
		if verr != nil {
			st.VerificationError = verr.Error()
		}
		out = append(out, st)
	}
	return out, nil
}
