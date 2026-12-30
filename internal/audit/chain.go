package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// GenesisHash is the prev_hash of the first row (§4.1): 32 zero bytes.
var GenesisHash = make([]byte, sha256.Size)

// ErrNotFound is returned by Complete, ByID and Tail lookups on an unknown ID.
var ErrNotFound = errors.New("audit: decision not found")

// ErrConflict is returned when a completion update hits a row that is not
// pending (§4.2: the guarded completion UPDATE ... WHERE outcome='pending').
var ErrConflict = errors.New("audit: decision is not pending")

// Store is the embedded write-ahead hash-chained decision log (§3.2 T0 row,
// §4.2). Appends serialize on the chain head — the in-memory equivalent of
// the SELECT ... FOR UPDATE discipline. The Postgres-backed store arrives
// with the Core-wiring wave and must preserve these semantics.
type Store struct {
	mu        sync.Mutex
	decisions []*Decision
	byID      map[string]*Decision
	head      []byte // entry_hash of the last append; GenesisHash when empty
	headID    string
	anchors   []*Anchor
	prunedLen int64
	prunedHsh []byte
}

// NewStore returns an empty chain rooted at GenesisHash.
func NewStore() *Store {
	return &Store{byID: map[string]*Decision{}, head: append([]byte(nil), GenesisHash...)}
}

// Append validates d, assigns ID and Time when unset, normalizes evidence
// to its canonical rendering, chains the row onto the head, and stores it.
// The hash covers exactly the §4.2 payload columns — outcome, completed_at
// and void_reason are excluded so the guarded completion update cannot
// invalidate the chain. Write-ahead callers append BEFORE returning any
// verdict; an append failure must surface as deny (reason=fail-closed-audit).
func (s *Store) Append(d *Decision) error {
	if d == nil {
		return errors.New("audit: nil decision")
	}
	if d.ID == "" {
		d.ID = NewUUIDv7()
	}
	if d.Time.IsZero() {
		d.Time = time.Now()
	}
	d.Time = d.Time.UTC()
	if d.Outcome == "" {
		d.Outcome = OutcomePending
	}
	if err := d.Validate(); err != nil {
		return err
	}
	canon, err := CanonicalEvidence(d.Evidence)
	if err != nil {
		return err
	}
	d.Evidence = canon

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.byID[d.ID]; exists {
		return fmt.Errorf("audit: duplicate decision id %s", d.ID)
	}
	d.PrevHash = append([]byte(nil), s.head...)
	entry, err := entryHash(d)
	if err != nil {
		return err
	}
	d.EntryHash = entry
	s.decisions = append(s.decisions, d)
	s.byID[d.ID] = d
	s.head = append([]byte(nil), d.EntryHash...)
	s.headID = d.ID
	return nil
}

// LatestAllows is the AllowReader half of the memory store: the newest
// ENFORCING deploy-admission allow per (subject, artifact pin) under the
// active set, in first-allowed order (append order is ordinal order, so a
// forward scan with last-wins keeps the newest). Advisory rows and
// runtime-distribution rows are excluded, and a group whose NEWEST allow
// stamps the sandbox class is dropped with it (F-1): the compile-at-allow
// hook never fires on sandbox allows, so their rows must not re-claim the
// pin at boot — and the drop happens after the last-wins selection, so an
// older production allow never falls back into service behind a sandbox
// newest (re-served bytes would diverge from the recorded documentDigest).
func (s *Store) LatestAllows(activeSetHash []byte) ([]*Decision, error) {
	type key struct{ kind, ns, name, pin string }
	s.mu.Lock()
	defer s.mu.Unlock()
	latest := map[key]*Decision{}
	var order []key
	for _, d := range s.decisions {
		if d.Decision != DecisionAllow || d.Advisory || d.EvalPoint == EvalRuntimeDistribution ||
			d.ArtifactDigest == "" || !bytes.Equal(d.PolicySetHash, activeSetHash) {
			continue
		}
		k := key{d.SubjectKind, d.SubjectNS, d.SubjectName, d.ArtifactDigest}
		if _, seen := latest[k]; !seen {
			order = append(order, k)
		}
		latest[k] = d
	}
	out := make([]*Decision, 0, len(latest))
	for _, k := range order {
		if latest[k].SandboxClass() {
			continue
		}
		out = append(out, latest[k])
	}
	return out, nil
}

// Complete applies the guarded completion update: only the outcome columns,
// only on a pending row (§4.2). The chain is untouched by construction —
// outcome columns are excluded from the hash.
func (s *Store) Complete(id string, outcome string, voidReason string) error {
	switch outcome {
	case OutcomeApplied, OutcomeVoid:
	default:
		return fmt.Errorf("audit: invalid completion outcome %q", outcome)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.byID[id]
	if !ok {
		return ErrNotFound
	}
	if d.Outcome != OutcomePending {
		return ErrConflict
	}
	now := time.Now().UTC()
	d.Outcome = outcome
	d.CompletedAt = &now
	d.VoidReason = voidReason
	return nil
}

// Verify recomputes every entry hash and the prev_hash linkage. It returns
// an error naming the first corrupted row; nil means the chain is intact.
// After retention pruning the expected chain root is the recorded prune
// boundary hash instead of GenesisHash.
func (s *Store) Verify() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verifyLocked()
}

func (s *Store) verifyLocked() error {
	prev := append([]byte(nil), s.rootHash()...)
	for i, d := range s.decisions {
		if !bytes.Equal(d.PrevHash, prev) {
			return fmt.Errorf("audit: row %d prev_hash does not link", i)
		}
		want, err := entryHash(d)
		if err != nil {
			return fmt.Errorf("audit: row %d does not canonicalize: %w", i, err)
		}
		if !bytes.Equal(d.EntryHash, want) {
			return fmt.Errorf("audit: row %d entry_hash mismatch", i)
		}
		prev = append(prev[:0], d.EntryHash...)
	}
	return nil
}

func (s *Store) rootHash() []byte {
	if s.prunedLen > 0 && len(s.prunedHsh) == sha256.Size {
		return s.prunedHsh
	}
	return GenesisHash
}

// Tail returns the last n decisions (oldest first) for the read API.
func (s *Store) Tail(n int) ([]*Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > len(s.decisions) {
		n = len(s.decisions)
	}
	if n <= 0 {
		return nil, nil
	}
	out := make([]*Decision, n)
	copy(out, s.decisions[len(s.decisions)-n:])
	return out, nil
}

// Since returns the rows at index >= offset, oldest first — the
// event-forwarder's cursor view. The chain is append-only, so a cursor
// never re-winds; offset past the end returns nil.
func (s *Store) Since(offset int) []*Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	if offset < 0 {
		offset = 0
	}
	if offset >= len(s.decisions) {
		return nil
	}
	out := make([]*Decision, len(s.decisions)-offset)
	copy(out, s.decisions[offset:])
	return out
}

// decisionAt returns the row at index i under the store lock — the
// MemoryCursor's Done races concurrent appends and must not read the
// slice unlocked.
func (s *Store) decisionAt(i int) (*Decision, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i < 0 || i >= len(s.decisions) {
		return nil, false
	}
	return s.decisions[i], true
}

// ByID returns the decision with the given ID.
func (s *Store) ByID(id string) (*Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.byID[id]
	if !ok {
		return nil, ErrNotFound
	}
	return d, nil
}

// Head returns the current chain head hash and cumulative length (including
// rows removed by retention pruning) (§4.2 anchoring).
func (s *Store) Head() (hash []byte, length int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.head
	if len(s.decisions) == 0 && s.prunedLen > 0 {
		h = s.rootHash()
	}
	return append([]byte(nil), h...), len(s.decisions) + int(s.prunedLen), nil
}

// Chain is the read side the ops surface serves (Tail/Head/Verify) —
// implemented by the memory Store and the durable Postgres backend, so
// /verify and the decision read API work against both. Errors are
// durable-backend failures; the memory store's are always nil.
type Chain interface {
	Tail(n int) ([]*Decision, error)
	Head() (hash []byte, length int, err error)
	Verify() error
}

// AllowReader is the boot-recompile projection source (§5.9): the newest
// allow decision per (subject, artifact pin) recorded under the given
// ACTIVE policy set. Optional capability — the runtime-policy hydrator
// uses it only when the writer implements it; memory and Postgres both do.
type AllowReader interface {
	LatestAllows(activeSetHash []byte) ([]*Decision, error)
}

// EntryHash computes §4.2's sha256(prev_hash || canonical payload) for d
// with d.PrevHash as the link. Exported for the durable backend, which
// must derive the IDENTICAL hash — memory and Postgres chains verify with
// the same /verify (the lead's digest-match pin, audit edition).
func EntryHash(d *Decision) ([]byte, error) { return entryHash(d) }

// entryHash computes §4.2: sha256(prev_hash || canonical_json(payload)).
// The payload columns are exactly the §4.2 list; policy_set_hash renders as
// lowercase hex, time as UTC RFC 3339 with nanoseconds.
func entryHash(d *Decision) ([]byte, error) {
	canonical, err := Canonicalize(payload(d))
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(d.PrevHash)
	h.Write(canonical)
	return h.Sum(nil), nil
}

// payload builds the §4.2 canonical payload object. Evidence is stored
// canonical (Append normalizes), so the tree re-render is deterministic.
// Time renders µs-truncated: Postgres timestamptz cannot hold nanoseconds
// (pgx encodes Nanosecond()/1000), so the hash must be derived from the
// µs value BOTH backends agree on — full-precision hashing breaks /verify
// on every durable row.
func payload(d *Decision) map[string]any {
	return map[string]any{
		"time":            d.Time.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
		"eval_point":      d.EvalPoint,
		"advisory":        d.Advisory,
		"decision":        d.Decision,
		"rule_ids":        stringsToAny(d.RuleIDs),
		"policy_ids":      stringsToAny(d.PolicyIDs),
		"policy_set_hash": hex.EncodeToString(d.PolicySetHash),
		"severity":        d.Severity,
		"request_id":      d.RequestID,
		"subject_kind":    d.SubjectKind,
		"subject_ns":      d.SubjectNS,
		"subject_name":    d.SubjectName,
		"artifact_digest": d.ArtifactDigest,
		"workspace_id":    d.WorkspaceID,
		"principal_id":    d.PrincipalID,
		"evidence":        jsonRawValue(d.Evidence),
		"reason":          d.Reason,
	}
}

// jsonRawValue decodes canonical JSON into the any tree the canonicalizer
// understands (integers preserved as json.Number).
func jsonRawValue(canonical []byte) any {
	if len(canonical) == 0 {
		return map[string]any{}
	}
	dec := json.NewDecoder(bytes.NewReader(canonical))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return map[string]any{}
	}
	return v
}

func stringsToAny(ss []string) []any {
	if len(ss) == 0 {
		return []any{}
	}
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
