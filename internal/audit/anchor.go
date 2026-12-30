package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

// ZeroHeadID is the head_id recorded when the chain has no rows yet.
const ZeroHeadID = "00000000-0000-0000-0000-000000000000"

// ErrNoAnchor reports that no anchor row exists.
var ErrNoAnchor = errors.New("audit: no anchors recorded")

// Anchor is one §4.1 gate.audit_anchors row: a nightly external anchor of
// (head_hash, head_length) with the sink receipt stored alongside.
type Anchor struct {
	ID         string          `json:"id"`
	AnchoredAt time.Time       `json:"anchoredAt"`
	HeadID     string          `json:"headId"`
	HeadHash   []byte          `json:"-"`
	HeadLength int64           `json:"headLength"`
	Sink       string          `json:"sink"`
	Receipt    json.RawMessage `json:"receipt,omitempty"`
}

// HeadHashString renders the raw 32-byte head hash as sha256:<hex>.
func (a *Anchor) HeadHashString() string {
	return "sha256:" + hex.EncodeToString(a.HeadHash)
}

// AnchorStore is the anchor persistence surface implemented by both the
// memory Store and the Postgres backend.
type AnchorStore interface {
	InsertAnchor(a *Anchor) error
	LatestAnchor() (*Anchor, error)
	ListAnchors(limit int) ([]*Anchor, error)
	// DecisionHashAtLength returns the entry hash of the decision at the
	// cumulative chain length (1-based ordinal), or ErrNotFound when that
	// row was pruned or never existed.
	DecisionHashAtLength(length int64) ([]byte, error)
}

// HeadPointer is the chain head as the anchor job records it.
type HeadPointer struct {
	ID     string
	Hash   []byte
	Length int64
}

// HeadReader is the anchor-job capability: the head row ID plus cumulative
// length (including rows removed by retention pruning).
type HeadReader interface {
	HeadPtr() (HeadPointer, error)
}

// ChainLedger is the full audit capability set the ops surfaces and anchor
// runner need (memory and Postgres both implement it).
type ChainLedger interface {
	Chain
	HeadReader
	AnchorStore
	VerifyTail(n int) error
	FirstDecisionTime() (time.Time, bool, error)
}

// PruneResult reports what a retention prune removed.
type PruneResult struct {
	Decisions  int64
	PrunedLen  int64
	HeadHash   []byte
	CutoffTime time.Time
}

// DecisionPruner is the retention operator-action surface.
type DecisionPruner interface {
	PruneDecisionsBefore(ctx context.Context, before time.Time) (PruneResult, error)
}

func cloneAnchor(a *Anchor) *Anchor {
	c := *a
	c.HeadHash = append([]byte(nil), a.HeadHash...)
	if a.Receipt != nil {
		c.Receipt = append(json.RawMessage(nil), a.Receipt...)
	}
	return &c
}

// InsertAnchor validates and stores one anchor row.
func (s *Store) InsertAnchor(a *Anchor) error {
	if a == nil {
		return errors.New("audit: nil anchor")
	}
	if len(a.HeadHash) != sha256.Size {
		return fmt.Errorf("audit: anchor head hash must be %d bytes", sha256.Size)
	}
	if a.HeadLength < 0 {
		return errors.New("audit: anchor head length must be non-negative")
	}
	if a.Sink == "" {
		return errors.New("audit: anchor sink is required")
	}
	c := cloneAnchor(a)
	if c.ID == "" {
		c.ID = NewUUIDv7()
	}
	if c.AnchoredAt.IsZero() {
		c.AnchoredAt = time.Now().UTC()
	}
	c.AnchoredAt = c.AnchoredAt.UTC().Truncate(time.Microsecond)
	if c.HeadID == "" {
		c.HeadID = ZeroHeadID
	}
	if len(c.Receipt) > 0 && !json.Valid(c.Receipt) {
		return errors.New("audit: anchor receipt is not valid JSON")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.anchors {
		if existing.ID == c.ID {
			return fmt.Errorf("audit: duplicate anchor id %s", c.ID)
		}
	}
	s.anchors = append(s.anchors, c)
	a.ID, a.AnchoredAt, a.HeadID = c.ID, c.AnchoredAt, c.HeadID
	return nil
}

// LatestAnchor returns the newest anchor by anchored_at (ties broken by
// later insertion order), or ErrNoAnchor.
func (s *Store) LatestAnchor() (*Anchor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.anchors) == 0 {
		return nil, ErrNoAnchor
	}
	best := s.anchors[0]
	for _, a := range s.anchors[1:] {
		if !a.AnchoredAt.Before(best.AnchoredAt) {
			best = a
		}
	}
	return cloneAnchor(best), nil
}

// ListAnchors returns up to limit anchors newest-first.
func (s *Store) ListAnchors(limit int) ([]*Anchor, error) {
	if limit <= 0 {
		limit = 20
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Anchor, 0, len(s.anchors))
	for i := len(s.anchors) - 1; i >= 0; i-- {
		out = append(out, cloneAnchor(s.anchors[i]))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].AnchoredAt.After(out[j].AnchoredAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// DecisionHashAtLength returns the entry hash of the 1-based cumulative
// chain row, or ErrNotFound when pruned/absent.
func (s *Store) DecisionHashAtLength(length int64) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if length <= 0 {
		return nil, ErrNotFound
	}
	idx := length - 1 - s.prunedLen
	if idx < 0 || idx >= int64(len(s.decisions)) {
		return nil, ErrNotFound
	}
	return append([]byte(nil), s.decisions[idx].EntryHash...), nil
}

// HeadPtr implements HeadReader.
func (s *Store) HeadPtr() (HeadPointer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := append([]byte(nil), s.head...)
	id := s.headID
	if len(s.decisions) == 0 {
		if s.prunedLen > 0 {
			h = append([]byte(nil), s.rootHash()...)
		}
		id = ZeroHeadID
	}
	if id == "" {
		id = ZeroHeadID
	}
	return HeadPointer{ID: id, Hash: h, Length: int64(len(s.decisions)) + s.prunedLen}, nil
}

// FirstDecisionTime returns the oldest retained decision's time.
func (s *Store) FirstDecisionTime() (time.Time, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.decisions) == 0 {
		return time.Time{}, false, nil
	}
	return s.decisions[0].Time, true, nil
}

// VerifyTail verifies the last n retained rows (boundary-linked to the
// preceding row, the prune root, or genesis). n<=0 is a no-op.
func (s *Store) VerifyTail(n int) error {
	if n <= 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	total := len(s.decisions)
	if total <= n {
		return s.verifyLocked()
	}
	start := total - n - 1
	prev := append([]byte(nil), s.decisions[start].EntryHash...)
	for i := start + 1; i < total; i++ {
		d := s.decisions[i]
		if string(d.PrevHash) != string(prev) {
			return fmt.Errorf("audit: tail row %d prev_hash does not link", i)
		}
		want, err := entryHash(d)
		if err != nil {
			return fmt.Errorf("audit: tail row %d does not canonicalize: %w", i, err)
		}
		if string(d.EntryHash) != string(want) {
			return fmt.Errorf("audit: tail row %d entry_hash mismatch", i)
		}
		prev = append(prev[:0], d.EntryHash...)
	}
	return nil
}

// PruneDecisionsBefore removes the chain prefix whose decisions predate
// before (memory mirror of the Postgres operator prune): rows are removed
// as a contiguous prefix so the recorded boundary hash keeps the retained
// chain verifiable. It is never invoked by a background loop — retention
// requires an explicit operator action (design-gate §4.2).
func (s *Store) PruneDecisionsBefore(ctx context.Context, before time.Time) (PruneResult, error) {
	if err := ctx.Err(); err != nil {
		return PruneResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := -1
	for i, d := range s.decisions {
		if d.Time.Before(before) {
			k = i
		}
	}
	res := PruneResult{CutoffTime: before, PrunedLen: s.prunedLen}
	if k < 0 {
		res.HeadHash = append([]byte(nil), s.rootHash()...)
		return res, nil
	}
	last := s.decisions[k]
	for i := 0; i <= k; i++ {
		delete(s.byID, s.decisions[i].ID)
	}
	remaining := make([]*Decision, len(s.decisions)-(k+1))
	copy(remaining, s.decisions[k+1:])
	s.decisions = remaining
	s.prunedLen += int64(k + 1)
	s.prunedHsh = append([]byte(nil), last.EntryHash...)
	if len(s.decisions) == 0 {
		s.head = append([]byte(nil), last.EntryHash...)
		s.headID = ""
	}
	res.Decisions = int64(k + 1)
	res.PrunedLen = s.prunedLen
	res.HeadHash = append([]byte(nil), s.prunedHsh...)
	return res, nil
}

// VerifyAnchorOnRead checks a stored anchor against the retained chain: the
// row at head_length must still hash to head_hash. A pruned head row cannot
// be re-checked against the local table (retention drops rows while anchors
// survive) and returns (false, nil).
func VerifyAnchorOnRead(store AnchorStore, a *Anchor) (verifiable bool, err error) {
	if a == nil {
		return false, errors.New("audit: nil anchor")
	}
	if len(a.HeadHash) != sha256.Size {
		return true, errors.New("audit: anchor head hash is malformed")
	}
	if a.HeadLength == 0 {
		if string(a.HeadHash) == string(GenesisHash) {
			return true, nil
		}
		return false, nil
	}
	if hr, ok := store.(interface {
		Head() ([]byte, int, error)
	}); ok {
		_, headLen, err := hr.Head()
		if err != nil {
			return true, err
		}
		if a.HeadLength > int64(headLen) {
			return true, fmt.Errorf("audit: anchor %s head_length %d exceeds chain length %d", a.ID, a.HeadLength, headLen)
		}
	}
	got, err := store.DecisionHashAtLength(a.HeadLength)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if string(got) != string(a.HeadHash) {
		return true, fmt.Errorf("audit: anchor %s head_hash does not match decision at length %d", a.ID, a.HeadLength)
	}
	return true, nil
}
