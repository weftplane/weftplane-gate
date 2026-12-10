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
// partitioned (retention is a chart-value concern, later), and `ordinal`
// orders rows for Tail/Since/outbox — the prev_hash chain carries the
// tamper evidence, not the ordering.
package pgaudit

import (
	"context"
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
	err = tx.QueryRow(ctx, `select entry_hash from gate.decisions order by ordinal desc limit 1`).Scan(&head)
	if errors.Is(err, pgx.ErrNoRows) {
		head = append([]byte(nil), audit.GenesisHash...)
	} else if err != nil {
		return fmt.Errorf("pg audit: head read: %w", err)
	}
	d.PrevHash = append([]byte(nil), head...)
	entry, err := audit.EntryHash(d)
	if err != nil {
		return err
	}
	d.EntryHash = entry
	_, err = tx.Exec(ctx, `insert into gate.decisions (id, time, eval_point, advisory, decision, would_decision,
		rule_ids, policy_ids, policy_set_hash, severity, request_id,
		subject_kind, subject_ns, subject_name, artifact_digest, workspace_id,
		principal_id, evidence, reason, prev_hash, entry_hash, completed_at, void_reason)
		values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)`,
		d.ID, d.Time, d.EvalPoint, d.Advisory, d.Decision, d.WouldDecision,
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

// Verify recomputes every entry hash and the prev_hash linkage, in
// ordinal order.
func (s *Store) Verify() error {
	ctx, cancel := opCtx()
	defer cancel()
	rows, err := s.pool.Query(ctx, `select `+cols+` from gate.decisions order by ordinal`)
	if err != nil {
		return fmt.Errorf("pg audit: verify: %w", err)
	}
	defer rows.Close()
	prev := append([]byte(nil), audit.GenesisHash...)
	i := 0
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return fmt.Errorf("pg audit: verify scan: %w", err)
		}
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

// Head returns the current chain head hash and length.
func (s *Store) Head() ([]byte, int, error) {
	ctx, cancel := opCtx()
	defer cancel()
	var head []byte
	err := s.pool.QueryRow(ctx, `select entry_hash from gate.decisions order by ordinal desc limit 1`).Scan(&head)
	if errors.Is(err, pgx.ErrNoRows) {
		head = append([]byte(nil), audit.GenesisHash...)
	} else if err != nil {
		return nil, 0, fmt.Errorf("pg audit: head: %w", err)
	}
	var length int
	if err := s.pool.QueryRow(ctx, `select count(*) from gate.decisions`).Scan(&length); err != nil {
		return nil, 0, fmt.Errorf("pg audit: count: %w", err)
	}
	return head, length, nil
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
