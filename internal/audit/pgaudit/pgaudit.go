// Package pgaudit is the §4.1/§4.2 durable decision chain: gate.decisions
// in Postgres behind the same semantics as the memory store — identical
// entry hashes (audit.EntryHash), guarded completion, and the outbox
// watermark (the forwarded column is the persisted event cursor: a crash
// between Deliver and Done redelivers, and Core dedupes on the event id).
// Appends serialize on pg_advisory_xact_lock — the SELECT ... FOR UPDATE
// discipline of the memory store, one level up.
//
// Schema deviations from the §4.1 sketch (decision-log entry accompanies
// the slice): rule_ids/policy_ids are text[] (policy and rule ids are
// dotted names, not uuids), workspace_id/principal_id are text (same
// opaque-principal rationale as the approvals slice), the table is not
// partitioned (retention runs as an explicit operator prune of the oldest
// prefix, with the prune boundary recorded in gate.chain_state so the
// retained suffix stays verifiable and appends keep chaining from the
// pruned head), and `ordinal` orders rows for Tail/Since/outbox and is the
// cumulative chain length — the prev_hash chain carries the tamper
// evidence, not the ordering.
package pgaudit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/weftplane/weftplane-gate/internal/audit"
)

// opTimeout bounds every round; appends hold the advisory lock only for
// in-transaction SQL, never for I/O outside it.
const opTimeout = 5 * time.Second

// lockKey serializes chain appends. One fixed key: every gate writer
// instance queues on the same lock, in-transaction.
const lockKey = 0x77656674 // "weft"

// Store is the Postgres decision chain. Construct with New.
type Store struct {
	pool *pgxpool.Pool
}

// New connects and applies the idempotent §4.1 DDL. Boot fails on an
// unreachable backend — same posture as the approvals slice.
func New(ctx context.Context, url string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("pg audit: parse url: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("pg audit: connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pg audit: ping: %w", err)
	}
	if _, err := pool.Exec(ctx, ddl); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pg audit: ddl: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

// Ping reports Postgres reachability for /readyz.
func (s *Store) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	if err := s.pool.Ping(ctx); err != nil {
		return fmt.Errorf("pg audit: ping: %w", err)
	}
	return nil
}

// ChainWritable probes the append path's lock/write capability for /readyz
// without appending a row (transaction takes the writer advisory lock,
// checks table privileges, and rolls back).
func (s *Store) ChainWritable(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("pg audit: writable begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck — probe only
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return fmt.Errorf("pg audit: writable lock: %w", err)
	}
	var ok bool
	err = tx.QueryRow(ctx, `select has_table_privilege('gate.decisions', 'INSERT')
		and has_table_privilege('gate.audit_anchors', 'INSERT')
		and has_table_privilege('gate.chain_state', 'SELECT')
		and has_table_privilege('gate.chain_state', 'UPDATE')`).Scan(&ok)
	if err != nil {
		return fmt.Errorf("pg audit: writable privilege probe: %w", err)
	}
	if !ok {
		return errors.New("pg audit: audit chain tables are not writable by this role")
	}
	return nil
}

const ddl = `
create schema if not exists gate;
create table if not exists gate.decisions (
	id uuid primary key,
	time timestamptz not null,
	ordinal bigint generated always as identity,
	eval_point text not null,
	advisory boolean not null default false,
	decision text not null,
	would_decision text not null default '',
	rule_ids text[] not null default '{}',
	policy_ids text[] not null default '{}',
	policy_set_hash bytea not null,
	severity text not null default '',
	request_id text not null,
	subject_kind text not null default '', subject_ns text not null default '', subject_name text not null default '',
	artifact_digest text not null default '',
	workspace_id text not null default '',
	principal_id text not null default '',
	evidence jsonb not null,
	reason text not null,
	prev_hash bytea not null,
	entry_hash bytea not null,
	outcome text not null default 'pending' check (outcome in ('pending','applied','void')),
	completed_at timestamptz,
	void_reason text,
	forwarded boolean not null default false
);
create index if not exists gate_decisions_time_idx on gate.decisions (time);
create index if not exists gate_decisions_request_idx on gate.decisions (request_id);
create index if not exists gate_decisions_digest_idx on gate.decisions (artifact_digest);
create index if not exists gate_decisions_workspace_time_idx on gate.decisions (workspace_id, time);
create index if not exists gate_decisions_unforwarded_idx on gate.decisions (ordinal) where not forwarded;
create table if not exists gate.chain_state (
	singleton boolean primary key default true check (singleton),
	pruned_length bigint not null default 0,
	pruned_hash bytea,
	pruned_at timestamptz
);
insert into gate.chain_state (singleton) values (true) on conflict (singleton) do nothing;
create table if not exists gate.audit_anchors (
	id uuid primary key,
	anchored_at timestamptz not null,
	head_id uuid not null,
	head_hash bytea not null,
	head_length bigint not null,
	sink text not null,
	receipt jsonb
);
create index if not exists gate_audit_anchors_anchored_idx on gate.audit_anchors (anchored_at desc);
`

const cols = `id, time, ordinal, eval_point, advisory, decision, would_decision,
	rule_ids, policy_ids, policy_set_hash, severity, request_id,
	subject_kind, subject_ns, subject_name, artifact_digest, workspace_id,
	principal_id, evidence, reason, prev_hash, entry_hash, outcome, completed_at, void_reason`

func opCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), opTimeout)
}

func scanDecision(row pgx.Row) (*audit.Decision, error) {
	d := &audit.Decision{}
	var ruleIDs, policyIDs []string
	err := row.Scan(&d.ID, &d.Time, new(int64), &d.EvalPoint, &d.Advisory, &d.Decision,
		&d.WouldDecision, &ruleIDs, &policyIDs, &d.PolicySetHash, &d.Severity, &d.RequestID,
		&d.SubjectKind, &d.SubjectNS, &d.SubjectName, &d.ArtifactDigest, &d.WorkspaceID,
		&d.PrincipalID, &d.Evidence, &d.Reason, &d.PrevHash, &d.EntryHash, &d.Outcome,
		&d.CompletedAt, &d.VoidReason)
	if err != nil {
		return nil, err
	}
	d.RuleIDs, d.PolicyIDs = ruleIDs, policyIDs
	return d, nil
}

// Append validates and chains d onto the live head. Validation and
// canonicalization run before the transaction; the advisory lock covers
// head-read → hash → insert atomically, so two writers can never hash
// against the same prev.
func (s *Store) Append(d *audit.Decision) error {
	if d == nil {
		return errors.New("audit: nil decision")
	}
	if d.ID == "" {
		d.ID = audit.NewUUIDv7()
	}
	d.Time = d.Time.UTC()
	if d.Time.IsZero() {
		d.Time = time.Now().UTC()
	}
	// timestamptz holds only microseconds (pgx encodes Nanosecond()/1000):
	// normalize before hashing so the stored row is byte-exactly the hashed
	// payload and /verify reproduces it.
	d.Time = d.Time.Truncate(time.Microsecond)
	if d.Outcome == "" {
		d.Outcome = audit.OutcomePending
	}
	// A no-rules allow carries nil RuleIDs/PolicyIDs (Engine.PolicyIDs(nil)
	// is nil); pgx encodes nil []string as SQL NULL, which the NOT NULL
	// text[] columns refuse — every such allow would fail closed at append.
	// Canonicalize to empty BEFORE EntryHash so the stored arrays are '{}'
	// and match the hashed payload byte-exactly (stringsToAny already maps
	// nil and empty alike, so the hash value is unchanged).
	if d.RuleIDs == nil {
		d.RuleIDs = []string{}
	}
	if d.PolicyIDs == nil {
		d.PolicyIDs = []string{}
	}
	if err := d.Validate(); err != nil {
		return err
	}
	canon, err := audit.CanonicalEvidence(d.Evidence)
	if err != nil {
		return err
	}
	d.Evidence = canon

	ctx, cancel := opCtx()
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("pg audit: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck — commit is the only path forward
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return fmt.Errorf("pg audit: lock: %w", err)
	}
	var head []byte
	var lastOrdinal int64
	err = tx.QueryRow(ctx, `select ordinal, entry_hash from gate.decisions order by ordinal desc limit 1`).Scan(&lastOrdinal, &head)
	if errors.Is(err, pgx.ErrNoRows) {
		root, prunedLen, rootErr := chainState(ctx, tx)
		if rootErr != nil {
			return fmt.Errorf("pg audit: head read: %w", rootErr)
		}
		head = root
		lastOrdinal = prunedLen
	} else if err != nil {
		return fmt.Errorf("pg audit: head read: %w", err)
	}
	d.PrevHash = append([]byte(nil), head...)
	entry, err := audit.EntryHash(d)
	if err != nil {
		return err
	}
	d.EntryHash = entry
	// Assign the ordinal explicitly under the append lock so failed inserts
	// cannot consume identity values and leave gaps in the chain position.
	_, err = tx.Exec(ctx, `insert into gate.decisions (ordinal, id, time, eval_point, advisory, decision, would_decision,
		rule_ids, policy_ids, policy_set_hash, severity, request_id,
		subject_kind, subject_ns, subject_name, artifact_digest, workspace_id,
		principal_id, evidence, reason, prev_hash, entry_hash, completed_at, void_reason)
		overriding system value
		values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24)`,
		lastOrdinal+1, d.ID, d.Time, d.EvalPoint, d.Advisory, d.Decision, d.WouldDecision,
		d.RuleIDs, d.PolicyIDs, d.PolicySetHash, d.Severity, d.RequestID,
		d.SubjectKind, d.SubjectNS, d.SubjectName, d.ArtifactDigest, d.WorkspaceID,
		d.PrincipalID, d.Evidence, d.Reason, d.PrevHash, d.EntryHash, d.CompletedAt, d.VoidReason)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return fmt.Errorf("audit: duplicate decision id %s", d.ID)
	}
	if err != nil {
		return fmt.Errorf("pg audit: insert: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("pg audit: commit: %w", err)
	}
	return nil
}

// Complete applies the guarded completion update — only the outcome
// columns, only on a pending row (§4.2); the chain is untouched by
// construction.
func (s *Store) Complete(id string, outcome string, voidReason string) error {
	switch outcome {
	case audit.OutcomeApplied, audit.OutcomeVoid:
	default:
		return fmt.Errorf("audit: invalid completion outcome %q", outcome)
	}
	ctx, cancel := opCtx()
	defer cancel()
	tag, err := s.pool.Exec(ctx, `update gate.decisions set outcome=$2, completed_at=$3, void_reason=$4
		where id=$1 and outcome='pending'`, id, outcome, time.Now().UTC(), voidReason)
	if err != nil {
		return fmt.Errorf("pg audit: complete: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var probe string
	err = s.pool.QueryRow(ctx, `select outcome from gate.decisions where id=$1`, id).Scan(&probe)
	if errors.Is(err, pgx.ErrNoRows) {
		return audit.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("pg audit: complete probe: %w", err)
	}
	return audit.ErrConflict
}

// Verify recomputes every retained row's entry hash and prev_hash linkage
// in ordinal order, starting from the prune boundary (or genesis when
// nothing has been pruned), and requires ordinals to advance past the
// prune boundary.
func (s *Store) Verify() error {
	ctx, cancel := opCtx()
	defer cancel()
	root, prunedLen, err := chainState(ctx, s.pool)
	if err != nil {
		return fmt.Errorf("pg audit: verify state: %w", err)
	}
	rows, err := s.pool.Query(ctx, `select ordinal, `+cols+` from gate.decisions order by ordinal`)
	if err != nil {
		return fmt.Errorf("pg audit: verify: %w", err)
	}
	defer rows.Close()
	prev := append([]byte(nil), root...)
	prevOrdinal := prunedLen
	i := 0
	for rows.Next() {
		d, ordinal, err := scanDecisionWithOrdinal(rows)
		if err != nil {
			return fmt.Errorf("pg audit: verify scan: %w", err)
		}
		if ordinal <= prevOrdinal {
			return fmt.Errorf("audit: row %d ordinal %d does not advance past %d", i, ordinal, prevOrdinal)
		}
		prevOrdinal = ordinal
		if string(d.PrevHash) != string(prev) {
			return fmt.Errorf("audit: row %d prev_hash does not link", i)
		}
		want, err := audit.EntryHash(d)
		if err != nil {
			return fmt.Errorf("audit: row %d does not canonicalize: %w", i, err)
		}
		if string(d.EntryHash) != string(want) {
			return fmt.Errorf("audit: row %d entry_hash mismatch", i)
		}
		prev = append(prev[:0], d.EntryHash...)
		i++
	}
	return rows.Err()
}

// VerifyTail verifies the last n retained rows (boundary-linked to the
// preceding row, the prune root, or genesis). n<=0 is a no-op.
func (s *Store) VerifyTail(n int) error {
	if n <= 0 {
		return nil
	}
	ctx, cancel := opCtx()
	defer cancel()
	rows, err := s.pool.Query(ctx, `select ordinal, `+cols+` from gate.decisions order by ordinal desc limit $1`, n+1)
	if err != nil {
		return fmt.Errorf("pg audit: verify tail: %w", err)
	}
	type row struct {
		d       *audit.Decision
		ordinal int64
	}
	var desc []row
	for rows.Next() {
		d, ordinal, err := scanDecisionWithOrdinal(rows)
		if err != nil {
			rows.Close()
			return fmt.Errorf("pg audit: verify tail scan: %w", err)
		}
		desc = append(desc, row{d: d, ordinal: ordinal})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	// Reverse to oldest-first.
	for i, j := 0, len(desc)-1; i < j; i, j = i+1, j-1 {
		desc[i], desc[j] = desc[j], desc[i]
	}
	var boundary []byte
	var start []row
	var prevOrdinal int64
	if len(desc) == n+1 {
		boundary = append([]byte(nil), desc[0].d.EntryHash...)
		prevOrdinal = desc[0].ordinal
		start = desc[1:]
	} else {
		root, prunedLen, err := chainState(ctx, s.pool)
		if err != nil {
			return fmt.Errorf("pg audit: verify tail state: %w", err)
		}
		boundary = root
		prevOrdinal = prunedLen
		start = desc
	}
	prev := boundary
	for i, r := range start {
		if r.ordinal <= prevOrdinal {
			return fmt.Errorf("audit: tail row %d ordinal %d does not advance past %d", i, r.ordinal, prevOrdinal)
		}
		prevOrdinal = r.ordinal
		if string(r.d.PrevHash) != string(prev) {
			return fmt.Errorf("audit: tail row %d prev_hash does not link", i)
		}
		want, err := audit.EntryHash(r.d)
		if err != nil {
			return fmt.Errorf("audit: tail row %d does not canonicalize: %w", i, err)
		}
		if string(r.d.EntryHash) != string(want) {
			return fmt.Errorf("audit: tail row %d entry_hash mismatch", i)
		}
		prev = append(prev[:0], r.d.EntryHash...)
	}
	return nil
}

// chainState reads the retention prune boundary.
func chainState(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (root []byte, prunedLen int64, err error) {
	var hash []byte
	err = q.QueryRow(ctx, `select pruned_length, pruned_hash from gate.chain_state where singleton`).Scan(&prunedLen, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return append([]byte(nil), audit.GenesisHash...), 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if prunedLen < 0 {
		return nil, 0, fmt.Errorf("pg audit: invalid pruned_length %d", prunedLen)
	}
	if prunedLen == 0 {
		return append([]byte(nil), audit.GenesisHash...), 0, nil
	}
	if len(hash) != 32 {
		return nil, 0, fmt.Errorf("pg audit: pruned boundary hash is %d bytes, want 32", len(hash))
	}
	return append([]byte(nil), hash...), prunedLen, nil
}

func scanDecisionWithOrdinal(row pgx.Row) (*audit.Decision, int64, error) {
	d := &audit.Decision{}
	var ordinal int64
	var ruleIDs, policyIDs []string
	err := row.Scan(&ordinal, &d.ID, &d.Time, new(int64), &d.EvalPoint, &d.Advisory, &d.Decision,
		&d.WouldDecision, &ruleIDs, &policyIDs, &d.PolicySetHash, &d.Severity, &d.RequestID,
		&d.SubjectKind, &d.SubjectNS, &d.SubjectName, &d.ArtifactDigest, &d.WorkspaceID,
		&d.PrincipalID, &d.Evidence, &d.Reason, &d.PrevHash, &d.EntryHash, &d.Outcome,
		&d.CompletedAt, &d.VoidReason)
	if err != nil {
		return nil, 0, err
	}
	d.RuleIDs, d.PolicyIDs = ruleIDs, policyIDs
	return d, ordinal, nil
}

// Tail returns the last n decisions, oldest first.
func (s *Store) Tail(n int) ([]*audit.Decision, error) {
	if n <= 0 {
		return nil, nil
	}
	ctx, cancel := opCtx()
	defer cancel()
	rows, err := s.pool.Query(ctx, `select `+cols+` from gate.decisions order by ordinal desc limit $1`, n)
	if err != nil {
		return nil, fmt.Errorf("pg audit: tail: %w", err)
	}
	defer rows.Close()
	var out []*audit.Decision
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return nil, fmt.Errorf("pg audit: tail scan: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// Head returns the current chain head hash and cumulative length (including
// rows removed by retention pruning) (§4.2 anchoring).
func (s *Store) Head() ([]byte, int, error) {
	p, err := s.HeadPtr()
	if err != nil {
		return nil, 0, err
	}
	return p.Hash, int(p.Length), nil
}

// HeadPtr implements audit.HeadReader: the head decision ID, hash and
// cumulative chain length including rows removed by an operator prune.
func (s *Store) HeadPtr() (audit.HeadPointer, error) {
	ctx, cancel := opCtx()
	defer cancel()
	root, prunedLen, err := chainState(ctx, s.pool)
	if err != nil {
		return audit.HeadPointer{}, fmt.Errorf("pg audit: head state: %w", err)
	}
	var id string
	var hash []byte
	var ordinal int64
	err = s.pool.QueryRow(ctx, `select id::text, entry_hash, ordinal from gate.decisions order by ordinal desc limit 1`).Scan(&id, &hash, &ordinal)
	if errors.Is(err, pgx.ErrNoRows) {
		return audit.HeadPointer{ID: audit.ZeroHeadID, Hash: root, Length: prunedLen}, nil
	}
	if err != nil {
		return audit.HeadPointer{}, fmt.Errorf("pg audit: head: %w", err)
	}
	return audit.HeadPointer{ID: id, Hash: append([]byte(nil), hash...), Length: ordinal}, nil
}

// FirstDecisionTime returns the oldest retained decision's time.
func (s *Store) FirstDecisionTime() (time.Time, bool, error) {
	ctx, cancel := opCtx()
	defer cancel()
	var t time.Time
	err := s.pool.QueryRow(ctx, `select time from gate.decisions order by ordinal asc limit 1`).Scan(&t)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("pg audit: first decision time: %w", err)
	}
	return t.UTC(), true, nil
}

// InsertAnchor validates and stores one gate.audit_anchors row.
func (s *Store) InsertAnchor(a *audit.Anchor) error {
	if a == nil {
		return errors.New("audit: nil anchor")
	}
	if len(a.HeadHash) != 32 {
		return fmt.Errorf("audit: anchor head hash must be 32 bytes")
	}
	if a.HeadLength < 0 {
		return errors.New("audit: anchor head length must be non-negative")
	}
	if a.Sink == "" {
		return errors.New("audit: anchor sink is required")
	}
	if len(a.Receipt) > 0 && !json.Valid(a.Receipt) {
		return errors.New("audit: anchor receipt is not valid JSON")
	}
	if a.ID == "" {
		a.ID = audit.NewUUIDv7()
	}
	if a.AnchoredAt.IsZero() {
		a.AnchoredAt = time.Now().UTC()
	}
	a.AnchoredAt = a.AnchoredAt.UTC().Truncate(time.Microsecond)
	if a.HeadID == "" {
		a.HeadID = audit.ZeroHeadID
	}
	var receipt any
	if len(a.Receipt) > 0 {
		receipt = json.RawMessage(a.Receipt)
	}
	ctx, cancel := opCtx()
	defer cancel()
	_, err := s.pool.Exec(ctx, `insert into gate.audit_anchors (id, anchored_at, head_id, head_hash, head_length, sink, receipt)
		values ($1,$2,$3,$4,$5,$6,$7::jsonb)`,
		a.ID, a.AnchoredAt, a.HeadID, a.HeadHash, a.HeadLength, a.Sink, receipt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return fmt.Errorf("audit: duplicate anchor id %s", a.ID)
	}
	if err != nil {
		return fmt.Errorf("pg audit: insert anchor: %w", err)
	}
	return nil
}

func scanAnchor(row pgx.Row) (*audit.Anchor, error) {
	a := &audit.Anchor{}
	var receipt []byte
	if err := row.Scan(&a.ID, &a.AnchoredAt, &a.HeadID, &a.HeadHash, &a.HeadLength, &a.Sink, &receipt); err != nil {
		return nil, err
	}
	a.AnchoredAt = a.AnchoredAt.UTC()
	if len(receipt) > 0 {
		a.Receipt = json.RawMessage(append([]byte(nil), receipt...))
	}
	return a, nil
}

const anchorCols = `id::text, anchored_at, head_id::text, head_hash, head_length, sink, receipt`

// LatestAnchor returns the newest anchor by anchored_at, or
// audit.ErrNoAnchor.
func (s *Store) LatestAnchor() (*audit.Anchor, error) {
	ctx, cancel := opCtx()
	defer cancel()
	a, err := scanAnchor(s.pool.QueryRow(ctx, `select `+anchorCols+` from gate.audit_anchors order by anchored_at desc, id desc limit 1`))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, audit.ErrNoAnchor
	}
	if err != nil {
		return nil, fmt.Errorf("pg audit: latest anchor: %w", err)
	}
	return a, nil
}

// ListAnchors returns up to limit anchors newest-first.
func (s *Store) ListAnchors(limit int) ([]*audit.Anchor, error) {
	if limit <= 0 {
		limit = 20
	}
	ctx, cancel := opCtx()
	defer cancel()
	rows, err := s.pool.Query(ctx, `select `+anchorCols+` from gate.audit_anchors order by anchored_at desc, id desc limit $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("pg audit: list anchors: %w", err)
	}
	defer rows.Close()
	var out []*audit.Anchor
	for rows.Next() {
		a, err := scanAnchor(rows)
		if err != nil {
			return nil, fmt.Errorf("pg audit: list anchors scan: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DecisionHashAtLength returns the entry hash of the 1-based cumulative
// chain row, or audit.ErrNotFound when pruned/absent.
func (s *Store) DecisionHashAtLength(length int64) ([]byte, error) {
	if length <= 0 {
		return nil, audit.ErrNotFound
	}
	ctx, cancel := opCtx()
	defer cancel()
	var hash []byte
	err := s.pool.QueryRow(ctx, `select entry_hash from gate.decisions where ordinal = $1`, length).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, audit.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("pg audit: decision hash at length: %w", err)
	}
	return append([]byte(nil), hash...), nil
}

// CountDecisionsBefore counts the contiguous chain prefix older than before
// (dry-run preview matching PruneDecisionsBefore's delete set).
func (s *Store) CountDecisionsBefore(ctx context.Context, before time.Time) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	var n int64
	if err := s.pool.QueryRow(ctx, `select count(*) from gate.decisions
		where ordinal <= coalesce((select max(ordinal) from gate.decisions where time < $1), 0)`, before).Scan(&n); err != nil {
		return 0, fmt.Errorf("pg audit: count before: %w", err)
	}
	return n, nil
}

// PruneDecisionsBefore removes the contiguous prefix of decisions whose
// time predates before and records the boundary hash in gate.chain_state so
// the retained suffix still verifies and appends keep chaining. It is an
// explicit operator action (§4.2), never a background loop.
func (s *Store) PruneDecisionsBefore(ctx context.Context, before time.Time) (audit.PruneResult, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return audit.PruneResult{}, fmt.Errorf("pg audit: prune begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck — commit is the only path forward
	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return audit.PruneResult{}, fmt.Errorf("pg audit: prune lock: %w", err)
	}
	root, prunedLen, err := chainState(ctx, tx)
	if err != nil {
		return audit.PruneResult{}, fmt.Errorf("pg audit: prune state: %w", err)
	}
	res := audit.PruneResult{CutoffTime: before, PrunedLen: prunedLen, HeadHash: root}
	var k int64
	if err := tx.QueryRow(ctx, `select coalesce(max(ordinal), 0) from gate.decisions where time < $1`, before).Scan(&k); err != nil {
		return audit.PruneResult{}, fmt.Errorf("pg audit: prune boundary: %w", err)
	}
	if k <= 0 {
		return res, nil
	}
	var boundary []byte
	if err := tx.QueryRow(ctx, `select entry_hash from gate.decisions where ordinal = $1`, k).Scan(&boundary); err != nil {
		return audit.PruneResult{}, fmt.Errorf("pg audit: prune boundary hash: %w", err)
	}
	tag, err := tx.Exec(ctx, `delete from gate.decisions where ordinal <= $1`, k)
	if err != nil {
		return audit.PruneResult{}, fmt.Errorf("pg audit: prune delete: %w", err)
	}
	if _, err := tx.Exec(ctx, `update gate.chain_state set pruned_length = $1, pruned_hash = $2, pruned_at = $3 where singleton`,
		k, boundary, time.Now().UTC()); err != nil {
		return audit.PruneResult{}, fmt.Errorf("pg audit: prune state update: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return audit.PruneResult{}, fmt.Errorf("pg audit: prune commit: %w", err)
	}
	res.Decisions = tag.RowsAffected()
	res.PrunedLen = k
	res.HeadHash = append([]byte(nil), boundary...)
	return res, nil
}

// LatestAllows is the AllowReader half (§5.9 boot recompile): the newest
// ENFORCING deploy-admission allow per (subject, artifact pin) under the
// active set — DISTINCT ON keeps the highest ordinal per group. Advisory
// rows and runtime-distribution rows are excluded, and a group whose
// NEWEST allow stamps the sandbox class is dropped with it (F-1): the
// compile-at-allow hook never fires on sandbox allows, so their rows must
// not re-claim the pin at boot. The drop runs against the SELECTED rows —
// never a WHERE conjunct — so an older production allow cannot fall back
// into service behind a sandbox newest (re-served bytes would diverge
// from the recorded documentDigest).
func (s *Store) LatestAllows(activeSetHash []byte) ([]*audit.Decision, error) {
	ctx, cancel := opCtx()
	defer cancel()
	rows, err := s.pool.Query(ctx, `select distinct on (subject_kind, subject_ns, subject_name, artifact_digest)
			subject_kind, subject_ns, subject_name, artifact_digest, id, policy_set_hash, workspace_id, evidence
		from gate.decisions
		where decision = $1 and artifact_digest <> '' and policy_set_hash = $2
			and not advisory and eval_point <> $3
		order by subject_kind, subject_ns, subject_name, artifact_digest, ordinal desc`,
		audit.DecisionAllow, activeSetHash, audit.EvalRuntimeDistribution)
	if err != nil {
		return nil, fmt.Errorf("pg audit: latest allows: %w", err)
	}
	defer rows.Close()
	var out []*audit.Decision
	for rows.Next() {
		d := &audit.Decision{Decision: audit.DecisionAllow}
		if err := rows.Scan(&d.SubjectKind, &d.SubjectNS, &d.SubjectName,
			&d.ArtifactDigest, &d.ID, &d.PolicySetHash, &d.WorkspaceID, &d.Evidence); err != nil {
			return nil, fmt.Errorf("pg audit: latest allows scan: %w", err)
		}
		if d.SandboxClass() {
			continue
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Next yields up to 100 undelivered rows in ordinal order — the outbox
// read; Done marks them (below) after delivery.
func (s *Store) Next() ([]*audit.Decision, error) {
	ctx, cancel := opCtx()
	defer cancel()
	rows, err := s.pool.Query(ctx, `select `+cols+` from gate.decisions where not forwarded order by ordinal limit 100`)
	if err != nil {
		return nil, fmt.Errorf("pg audit: outbox next: %w", err)
	}
	defer rows.Close()
	var out []*audit.Decision
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return nil, fmt.Errorf("pg audit: outbox scan: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Done marks one row's event handled. A crash before this redelivers —
// the at-least-once contract; consumers dedupe on the event id.
func (s *Store) Done(id string) error {
	ctx, cancel := opCtx()
	defer cancel()
	if _, err := s.pool.Exec(ctx, `update gate.decisions set forwarded=true where id=$1`, id); err != nil {
		return fmt.Errorf("pg audit: outbox done: %w", err)
	}
	return nil
}
