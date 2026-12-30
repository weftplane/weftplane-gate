package audit

// Approval-transition CloudEvents (design-gate §5.6 invariant 5, §6.7):
// every approval transition is already an invariant-5 row; this file is the
// mechanical mapping from those rows to the §5.6 catalog types, delivered
// at-least-once to Core's event hub. The mapping is ruled:
// requested=bind-pending, decided=decide, expired=sweep. A supersede void
// has no catalog type of its own — the superseding bind emits a fresh
// requested event, and the row carries the void.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// CloudEvent types Gate emits for approval transitions (core §5.6 catalog;
// the expired type is the design-gate.md:516 extension).
const (
	TypeApprovalRequested = "io.weftplane.approval.requested"
	TypeApprovalDecided   = "io.weftplane.approval.decided"
	TypeApprovalExpired   = "io.weftplane.approval.expired"

	// TypeAuditVerificationFailed is the §4.2 anchor/tail verification
	// failure alert class; TypeAuditRetentionPruned records an explicit
	// operator retention action in the Core chain.
	TypeAuditVerificationFailed = "io.weftplane.audit.verification_failed"
	TypeAuditRetentionPruned    = "io.weftplane.audit.retention_pruned"
)

// CoreEventsPath is Core's event-ingest endpoint. EventSource is the
// §5.6 `source` until per-cluster identity arrives with the Postgres
// binding.
const (
	CoreEventsPath = "/v1/events"
	EventSource    = "weftplane://gate"
)

// EventSchemaBase is the dataschema URI prefix; version 1 of
// each type is the initial payload schema.
const EventSchemaBase = "https://weftplane.io/schemas/events/"

// WefEventVersion is the extension attribute (major-only).
const WefEventVersion = 1

// approvalEventType maps an invariant-5 row's reason to its catalog type;
// "" means the row exports no event.
func approvalEventType(reason string) string {
	switch reason {
	case ReasonApprovalPending:
		return TypeApprovalRequested
	case ReasonApprovalDecided:
		return TypeApprovalDecided
	case ReasonApprovalExpired:
		return TypeApprovalExpired
	}
	return ""
}

// CloudEvent is the CloudEvents 1.0 envelope in structured mode
// (application/cloudevents+json). WefEventVersion rides as the
// extension attribute and DataSchema mirrors it.
type CloudEvent struct {
	SpecVersion     string `json:"specversion"`
	Type            string `json:"type"`
	Source          string `json:"source"`
	ID              string `json:"id"`
	Time            string `json:"time,omitempty"`
	DataContentType string `json:"datacontenttype,omitempty"`
	DataSchema      string `json:"dataschema,omitempty"`
	WefEventVersion int    `json:"wefteventversion,omitempty"`
	Data            any    `json:"data"`
}

// ApprovalEvent renders the invariant-5 row as its approval CloudEvent.
// The event id IS the chain row id: retries re-deliver the byte-identical
// envelope, and consumers dedupe on id (at-least-once). ok is false for
// rows that export no event (non-approval eval points, voided supersedes).
func ApprovalEvent(source string, d *Decision) (*CloudEvent, bool) {
	if d == nil || d.EvalPoint != EvalApproval {
		return nil, false
	}
	evtType := approvalEventType(d.Reason)
	if evtType == "" {
		return nil, false
	}
	data := map[string]any{
		"approvalId": "",
		"transition": d.Reason,
		"decision":   d.Decision,
		"subject":    map[string]any{"kind": d.SubjectKind, "ns": d.SubjectNS, "name": d.SubjectName},
		"workspace":  d.WorkspaceID,
		"principal":  d.PrincipalID,
	}
	// Evidence extras the row-writing path recorded (boundDecisionId and
	// changeDigest on requested rows, supersededBy on void rows) ride the
	// event verbatim — the row is the single source of truth.
	if len(d.Evidence) > 0 {
		dec := json.NewDecoder(bytes.NewReader(d.Evidence))
		dec.UseNumber()
		var ev map[string]any
		if dec.Decode(&ev) == nil {
			for _, k := range []string{"approvalId", "boundDecisionId", "changeDigest", "supersededBy"} {
				if v, ok := ev[k]; ok {
					data[k] = v
				}
			}
		}
	}
	return &CloudEvent{
		SpecVersion:     "1.0",
		Type:            evtType,
		Source:          source,
		ID:              d.ID,
		Time:            d.Time.UTC().Format(time.RFC3339Nano),
		DataContentType: "application/json",
		DataSchema:      EventSchemaBase + evtType + "/1.json",
		WefEventVersion: WefEventVersion,
		Data:            data,
	}, true
}

// AuditEvent builds an operational audit CloudEvent (anchor verification
// failure, explicit retention prune) for delivery to Core's event hub.
func AuditEvent(source, evtType, id string, at time.Time, data map[string]any) *CloudEvent {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	if id == "" {
		id = NewUUIDv7()
	}
	return &CloudEvent{
		SpecVersion:     "1.0",
		Type:            evtType,
		Source:          source,
		ID:              id,
		Time:            at.UTC().Format(time.RFC3339Nano),
		DataContentType: "application/json",
		DataSchema:      EventSchemaBase + evtType + "/1.json",
		WefEventVersion: WefEventVersion,
		Data:            data,
	}
}

// Sink delivers one event; an error defers it (the forwarder retries, it
// never skips).
type Sink interface {
	Deliver(ctx context.Context, e *CloudEvent) error
}

// HTTPSink POSTs structured-mode CloudEvents to a Core ingest URL. Build
// the client with admission.CoreTransport() so the delivery rides the
// Gate→Core mTLS channel.
type HTTPSink struct {
	URL    string
	Client *http.Client
}

func (h *HTTPSink) Deliver(ctx context.Context, e *CloudEvent) error {
	body, err := json.Marshal(e)
	if err != nil {
		return err
	}
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/cloudevents+json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("event sink %s responded %s", h.URL, resp.Status)
	}
	return nil
}

// Cursor is the forwarder's position: Next yields unhandled rows oldest-
// first; Done records one handled row (delivered, or exports no event).
// The memory adapter keeps the index in-process; the durable adapter
// persists it as the forwarded column — a crash between Deliver and Done
// redelivers, and consumers dedupe on the event id (at-least-once).
type Cursor interface {
	Next() ([]*Decision, error)
	Done(id string) error
}

// MemoryCursor walks the in-memory chain by index.
type MemoryCursor struct {
	Store *Store
	mu    sync.Mutex
	next  int
}

// NewMemoryCursor starts a cursor at the chain head (offset 0).
func NewMemoryCursor(s *Store) *MemoryCursor { return &MemoryCursor{Store: s} }

// Next returns the rows at or after the cursor.
func (c *MemoryCursor) Next() ([]*Decision, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Store.Since(c.next), nil
}

// Done advances past the row the forwarder handled.
func (c *MemoryCursor) Done(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d, ok := c.Store.decisionAt(c.next); ok && d.ID == id {
		c.next++
	}
	return nil
}

// Forwarder delivers approval rows at-least-once. It stops at the first
// deferral — later rows wait behind it, preserving per-row order — and a
// downed sink stalls the tail: the cursor never skips (stall-never-skip
// is the §6.7 contract Core consumes).
type Forwarder struct {
	Cursor Cursor
	Sink   Sink
	Source string
	// Log receives deferred-delivery and cursor-failure notices (nil = silent).
	Log func(msg, rowID string, err error)
}

// Tick delivers everything deliverable and returns the delivered count.
func (f *Forwarder) Tick() int {
	rows, err := f.Cursor.Next()
	if err != nil {
		if f.Log != nil {
			f.Log("approval event cursor failed", "", err)
		}
		return 0
	}
	delivered := 0
	for _, d := range rows {
		e, ok := ApprovalEvent(f.Source, d)
		if !ok {
			if err := f.Cursor.Done(d.ID); err != nil {
				if f.Log != nil {
					f.Log("approval event cursor advance failed", d.ID, err)
				}
				return delivered
			}
			continue
		}
		if err := f.Sink.Deliver(context.Background(), e); err != nil {
			if f.Log != nil {
				f.Log("approval event deferred", d.ID, err)
			}
			return delivered
		}
		if err := f.Cursor.Done(d.ID); err != nil {
			if f.Log != nil {
				f.Log("approval event cursor advance failed", d.ID, err)
			}
			return delivered
		}
		delivered++
	}
	return delivered
}

// Run ticks until ctx is done; it is the background loop main wires.
func (f *Forwarder) Run(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			f.Tick()
		}
	}
}
