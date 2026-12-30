// Package pgstore is the §4.1 durable approval backend: gate.approvals in
// Postgres behind the approval.Storer CAS contract. The memory store is
// the reference semantics — every transition here reproduces it exactly
// (contract-tested against both backends). Identity/eligibility never
// touch this package: the Service verifies them before any CAS round, so
// no row lock is ever held across the Core identity call (§4.1 binding).
//
// Schema deviations from the §4.1 sketch (decision-log entry accompanies
// the slice): decision_id/requested_by/decided_by are text (the actor
// boundary is an opaque principal string; production values are uuid v7,
// but the contract tests drive the same seeds through both backends), and
// there is intentionally no FK from decision_id to gate.decisions:
// admission binds a pending approval BEFORE it appends the decision row
// (write-ahead ordering; the decision's evidence carries approvalId), so
// the referenced row may not exist yet when the approval is created.
// Quorum record list, workspace, and the snapshotted object get columns
// the sketch folded away — quorum distinct-counting needs the records, and
// §5.6 GetApproval serves the snapshot. change_digest stays bytea: the
// canonical-JSON sha256, raw.
package pgstore

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/weftplane/weftplane-gate/internal/approval"
	"github.com/weftplane/weftplane-gate/internal/audit"
)

// opTimeout bounds every single-statement CAS round. The long-pole call
// (Core identity, ~seconds) runs in the Service BEFORE any store round,
// never inside one.
const opTimeout = 5 * time.Second

// Store is the Postgres approval store. A zero-value Store is unusable;
// construct with New.
type Store struct {
	pool *pgxpool.Pool
}

// New connects and applies the idempotent §4.1 DDL. Boot fails on an
// unreachable backend — a configured-but-broken durable store is a
// startup error, never a silent memory fallback (D-14: the fallback is
// for ABSENT config, not for failures).
func New(ctx context.Context, url string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("pg approvals: parse GATE_POSTGRES_URL: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("pg approvals: connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pg approvals: ping: %w", err)
	}
	if _, err := pool.Exec(ctx, ddl); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pg approvals: ddl: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

// Ping reports Postgres reachability for /readyz.
func (s *Store) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	if err := s.pool.Ping(ctx); err != nil {
		return fmt.Errorf("pg approvals: ping: %w", err)
	}
	return nil
}

// CountApprovalsBefore counts terminal approvals older than the cutoff
// (dry-run preview for the retention operator tool).
func (s *Store) CountApprovalsBefore(ctx context.Context, before time.Time) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	var n int64
	if err := s.pool.QueryRow(ctx, `select count(*) from gate.approvals where created_at < $1 and status <> 'pending'`, before).Scan(&n); err != nil {
		return 0, fmt.Errorf("pg approvals: count before: %w", err)
	}
	return n, nil
}

// PruneApprovalsBefore drops terminal approvals created before the cutoff;
// pending rows are never removed by retention. It is part of the explicit
// operator retention action (§4.2), never a background job.
func (s *Store) PruneApprovalsBefore(ctx context.Context, before time.Time) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	tag, err := s.pool.Exec(ctx, `delete from gate.approvals where created_at < $1 and status <> 'pending'`, before)
	if err != nil {
		return 0, fmt.Errorf("pg approvals: prune: %w", err)
	}
	return tag.RowsAffected(), nil
}

const ddl = `
create schema if not exists gate;
create table if not exists gate.approvals (
	id uuid primary key,
	decision_id text not null,
	change_digest bytea not null,
	subject_kind text not null, subject_ns text not null, subject_name text not null,
	workspace text not null default '',
	requested_by text not null,
	required_approvers jsonb not null,
	rule_ids text[] not null default '{}',
	approvals_required int not null,
	status text not null default 'pending' check (status in ('pending','approved','denied','expired','void')),
	expires_at timestamptz not null,
	decided_by text, decided_at timestamptz, note text, void_reason text,
	decisions jsonb not null default '[]',
	object jsonb,
	created_at timestamptz not null default now()
);
create index if not exists gate_approvals_decision_idx on gate.approvals (decision_id);
create index if not exists gate_approvals_status_expires_idx on gate.approvals (status, expires_at);
create unique index if not exists gate_approvals_pending_gen_idx
	on gate.approvals (subject_kind, subject_ns, subject_name, change_digest)
	where status = 'pending';
-- Pre-existing §4.1 databases (created before the rule_ids column rode
-- the §6.4 condition evidence) upgrade in place.
alter table gate.approvals add column if not exists rule_ids text[];
`

const cols = `id, decision_id, change_digest, subject_kind, subject_ns, subject_name,
	workspace, requested_by, required_approvers, rule_ids, approvals_required, status,
	expires_at, decided_by, decided_at, note, void_reason, decisions, object, created_at`

func opCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), opTimeout)
}

// digestBytes converts the "sha256:<64 hex>" digest to its raw 32 bytes;
// the inverse is digestString. A malformed digest is an internal error —
// the digest is derived server-side by admission, never carried from the
// wire.
func digestBytes(d string) ([]byte, error) {
	h, ok := strings.CutPrefix(d, "sha256:")
	if !ok {
		return nil, fmt.Errorf("pg approvals: digest missing sha256: prefix")
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("pg approvals: digest is not 32 bytes of hex")
	}
	return b, nil
}

func digestString(b []byte) (string, error) {
	if len(b) != 32 {
		return "", fmt.Errorf("pg approvals: stored digest is not 32 bytes")
	}
	return "sha256:" + hex.EncodeToString(b), nil
}

func scanApproval(row pgx.Row) (approval.Approval, error) {
	var a approval.Approval
	var digest []byte
	var status string
	var approvers, decisions []byte
	var ruleIDs []string
	var object []byte
	var decidedBy, note, voidReason *string
	err := row.Scan(&a.ID, &a.DecisionID, &digest, &a.SubjectKind, &a.SubjectNS, &a.SubjectName,
		&a.Workspace, &a.RequestedBy, &approvers, &ruleIDs, &a.ApprovalsRequired, &status,
		&a.ExpiresAt, &decidedBy, &a.DecidedAt, &note, &voidReason, &decisions, &object, &a.CreatedAt)
	if err != nil {
		return a, err
	}
	if a.ChangeDigest, err = digestString(digest); err != nil {
		return a, err
	}
	a.Status = approval.Status(status)
	a.RuleIDs = ruleIDs
	if err := json.Unmarshal(approvers, &a.RequiredApprovers); err != nil {
		return a, fmt.Errorf("pg approvals: required_approvers: %w", err)
	}
	if err := json.Unmarshal(decisions, &a.Decisions); err != nil {
		return a, fmt.Errorf("pg approvals: decisions: %w", err)
	}
	if decidedBy != nil {
		a.DecidedBy = *decidedBy
	}
	if note != nil {
		a.Note = *note
	}
	if voidReason != nil {
		a.VoidReason = *voidReason
	}
	a.Object = object
	return a, nil
}

// Create inserts a pending approval. A racing Observe on the same
// (subject, change_digest) loses the partial unique index and re-reads
// the winner — the durable form of the memory store's reuse.
func (s *Store) Create(a *approval.Approval) (*approval.Approval, error) {
	ctx, cancel := opCtx()
	defer cancel()
	digest, err := digestBytes(a.ChangeDigest)
	if err != nil {
		return nil, err
	}
	approvers, err := json.Marshal(a.RequiredApprovers)
	if err != nil {
		return nil, fmt.Errorf("pg approvals: required_approvers: %w", err)
	}
	a.ID = audit.NewUUIDv7()
	a.Status = approval.StatusPending
	a.CreatedAt = time.Now().UTC()
	ruleIDs := a.RuleIDs
	if ruleIDs == nil {
		ruleIDs = []string{}
	}
	_, err = s.pool.Exec(ctx, `insert into gate.approvals (`+cols+`) values
		($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'pending',$12,$13,$14,$15,$16,'[]',$17,$18)`,
		a.ID, a.DecisionID, digest, a.SubjectKind, a.SubjectNS, a.SubjectName,
		a.Workspace, a.RequestedBy, approvers, ruleIDs, a.ApprovalsRequired, a.ExpiresAt,
		nil, nil, nil, nil, objectJSON(a.Object), a.CreatedAt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return s.reuseSameGeneration(ctx, a)
	}
	if err != nil {
		return nil, fmt.Errorf("pg approvals: insert: %w", err)
	}
	return a, nil
}

// reuseSameGeneration returns the pending approval the racing insert
// already stored; a violation with no matching row surfaces the error.
func (s *Store) reuseSameGeneration(ctx context.Context, a *approval.Approval) (*approval.Approval, error) {
	digest, err := digestBytes(a.ChangeDigest)
	if err != nil {
		return nil, err
	}
	row := s.pool.QueryRow(ctx, `select `+cols+` from gate.approvals
		where subject_kind=$1 and subject_ns=$2 and subject_name=$3 and change_digest=$4 and status='pending'`,
		a.SubjectKind, a.SubjectNS, a.SubjectName, digest)
	out, err := scanApproval(row)
	if err != nil {
		return nil, fmt.Errorf("pg approvals: insert raced and re-read failed: %w", err)
	}
	return &out, nil
}

func objectJSON(o json.RawMessage) any {
	if len(o) == 0 {
		return nil
	}
	return o
}

// isUUID reports canonical 8-4-4-4-12 hex form — the only shape ids take
// (Create assigns audit.NewUUIDv7). A lookup with any other string can
// never match a row, so the id paths treat it as not-found instead of an
// encode error: the memory store's (zero, false) contract holds for both
// backends.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
				return false
			}
		}
	}
	return true
}

func (s *Store) Get(id string) (approval.Approval, bool, error) {
	if !isUUID(id) {
		return approval.Approval{}, false, nil
	}
	ctx, cancel := opCtx()
	defer cancel()
	a, err := scanApproval(s.pool.QueryRow(ctx, `select `+cols+` from gate.approvals where id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return approval.Approval{}, false, nil
	}
	if err != nil {
		return approval.Approval{}, false, fmt.Errorf("pg approvals: get: %w", err)
	}
	return a, true, nil
}

func (s *Store) List() ([]approval.Approval, error) {
	ctx, cancel := opCtx()
	defer cancel()
	rows, err := s.pool.Query(ctx, `select `+cols+` from gate.approvals`)
	if err != nil {
		return nil, fmt.Errorf("pg approvals: list: %w", err)
	}
	defer rows.Close()
	var out []approval.Approval
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, fmt.Errorf("pg approvals: list scan: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) BySubject(kind, ns, name string) ([]approval.Approval, error) {
	ctx, cancel := opCtx()
	defer cancel()
	rows, err := s.pool.Query(ctx, `select `+cols+` from gate.approvals
		where subject_kind=$1 and subject_ns=$2 and subject_name=$3`, kind, ns, name)
	if err != nil {
		return nil, fmt.Errorf("pg approvals: by-subject: %w", err)
	}
	defer rows.Close()
	var out []approval.Approval
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, fmt.Errorf("pg approvals: by-subject scan: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// VoidPending flips one pending approval to void — the durable CAS:
// rows-affected is the flip signal, exactly the memory store's mutex
// compare-and-set.
func (s *Store) VoidPending(id, reason string) (approval.Approval, bool, error) {
	if !isUUID(id) {
		return approval.Approval{}, false, nil
	}
	ctx, cancel := opCtx()
	defer cancel()
	row := s.pool.QueryRow(ctx, `update gate.approvals set status='void', void_reason=$2
		where id=$1 and status='pending' returning `+cols, id, reason)
	a, err := scanApproval(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return approval.Approval{}, false, nil
	}
	if err != nil {
		return approval.Approval{}, false, fmt.Errorf("pg approvals: void: %w", err)
	}
	return a, true, nil
}

// ExpirePending flips one pending approval past its deadline to expired
// (invariant 3). The strict `<` matches the memory store's now.After.
func (s *Store) ExpirePending(id string, now time.Time) (approval.Approval, bool, error) {
	if !isUUID(id) {
		return approval.Approval{}, false, nil
	}
	ctx, cancel := opCtx()
	defer cancel()
	row := s.pool.QueryRow(ctx, `update gate.approvals set status='expired'
		where id=$1 and status='pending' and expires_at < $2 returning `+cols, id, now)
	a, err := scanApproval(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return approval.Approval{}, false, nil
	}
	if err != nil {
		return approval.Approval{}, false, fmt.Errorf("pg approvals: expire: %w", err)
	}
	return a, true, nil
}

// RecordDecision is one serialized decide round: SELECT FOR UPDATE holds
// the row for pure in-Go guards only — the guard ladder mirrors the
// memory store line-for-line (expiry flip, terminal refusals, supersede
// digest guard, self-approval, duplicate principal, record + deny/quorum
// resolution) — then commits. Nothing here performs I/O while the lock
// is held.
func (s *Store) RecordDecision(id, guardDigest string, now time.Time, rec approval.DecisionRecord) (approval.Approval, approval.Flip, error) {
	if !isUUID(id) {
		return approval.Approval{}, approval.FlipNone, approval.ErrNotFound
	}
	ctx, cancel := opCtx()
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return approval.Approval{}, approval.FlipNone, fmt.Errorf("pg approvals: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck — commit is the only path forward
	a, err := scanApproval(tx.QueryRow(ctx, `select `+cols+` from gate.approvals where id=$1 for update`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return approval.Approval{}, approval.FlipNone, approval.ErrNotFound
	}
	if err != nil {
		return approval.Approval{}, approval.FlipNone, fmt.Errorf("pg approvals: decide lock: %w", err)
	}
	if a.Status == approval.StatusPending && now.After(a.ExpiresAt) {
		if _, err := tx.Exec(ctx, `update gate.approvals set status='expired' where id=$1`, id); err != nil {
			return approval.Approval{}, approval.FlipNone, fmt.Errorf("pg approvals: expire flip: %w", err)
		}
		a.Status = approval.StatusExpired
		// The flip must outlive this round — commit before returning the
		// refusal, else the deferred rollback discards the transition.
		if err := tx.Commit(ctx); err != nil {
			return approval.Approval{}, approval.FlipNone, fmt.Errorf("pg approvals: expire flip commit: %w", err)
		}
		return a, approval.FlipExpired, approval.ErrExpired
	}
	switch a.Status {
	case approval.StatusExpired:
		return a, approval.FlipNone, approval.ErrExpired
	case approval.StatusVoid:
		return a, approval.FlipNone, approval.ErrVoided
	case approval.StatusPending:
	default:
		return a, approval.FlipNone, approval.ErrNotPending
	}
	if a.ChangeDigest != guardDigest {
		if _, err := tx.Exec(ctx, `update gate.approvals set status='void', void_reason=$2 where id=$1`, id, "superseded by a newer generation"); err != nil {
			return approval.Approval{}, approval.FlipNone, fmt.Errorf("pg approvals: supersede void: %w", err)
		}
		a.Status = approval.StatusVoid
		a.VoidReason = "superseded by a newer generation"
		if err := tx.Commit(ctx); err != nil { // see expire flip — the void must persist
			return approval.Approval{}, approval.FlipNone, fmt.Errorf("pg approvals: supersede commit: %w", err)
		}
		return a, approval.FlipSuperseded, approval.ErrSuperseded
	}
	if a.RequestedBy == rec.By {
		return a, approval.FlipNone, approval.ErrSelfApproval
	}
	for _, d := range a.Decisions {
		if d.By == rec.By {
			return a, approval.FlipNone, approval.ErrAlreadyDecided
		}
	}
	a.Decisions = append(a.Decisions, rec)
	decisionsRaw, err := json.Marshal(a.Decisions)
	if err != nil {
		return approval.Approval{}, approval.FlipNone, fmt.Errorf("pg approvals: decisions marshal: %w", err)
	}
	resolved := rec.Decision == approval.DecisionDeny ||
		a.ApprovalsRequired <= 1 || distinctApprovers(a.Decisions) >= a.ApprovalsRequired
	if resolved {
		a.Status = approval.StatusDenied
		if rec.Decision != approval.DecisionDeny {
			a.Status = approval.StatusApproved
		}
		a.DecidedBy, a.DecidedAt, a.Note = rec.By, &now, rec.Note
		if _, err := tx.Exec(ctx, `update gate.approvals set decisions=$2, status=$3, decided_by=$4, decided_at=$5, note=$6 where id=$1`,
			id, decisionsRaw, string(a.Status), a.DecidedBy, now, rec.Note); err != nil {
			return approval.Approval{}, approval.FlipNone, fmt.Errorf("pg approvals: resolve: %w", err)
		}
	} else if _, err := tx.Exec(ctx, `update gate.approvals set decisions=$2 where id=$1`, id, decisionsRaw); err != nil {
		return approval.Approval{}, approval.FlipNone, fmt.Errorf("pg approvals: record: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return approval.Approval{}, approval.FlipNone, fmt.Errorf("pg approvals: commit: %w", err)
	}
	return a, approval.FlipNone, nil
}

func distinctApprovers(ds []approval.DecisionRecord) int {
	seen := map[string]bool{}
	for _, d := range ds {
		if d.Decision == approval.DecisionApprove {
			seen[d.By] = true
		}
	}
	return len(seen)
}
