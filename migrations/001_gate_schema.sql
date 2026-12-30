-- Idempotent Gate schema and grant migration for gate.decisions,
-- gate.approvals, gate.chain_state, and gate.audit_anchors.
--
-- Fresh umbrella installs already create schema gate AUTHORIZATION wp_gate
-- and grant CONNECT/CREATE on the database plus USAGE/CREATE on the schema;
-- Gate's startup DDL then creates and owns its tables as wp_gate. Run this
-- file as a database admin before upgrading least-privilege, external, or
-- pre-provisioned databases where wp_gate does not own the Gate tables.
--
-- Usage (psql sets gate_role to wp_gate unless overridden with -v gate_role=...):
--   psql "$ADMIN_DSN" -v gate_role=wp_gate -f migrations/001_gate_schema.sql
--
-- With the umbrella chart, use the database admin secret conventions:
-- embedded: secret weftplane-postgres-auth (key postgres-password, user postgres);
-- external: externalDatabase.adminSecret (adminUsernameKey/adminPasswordKey).

\set ON_ERROR_STOP on
\if :{?gate_role}
\else
\set gate_role wp_gate
\endif

create schema if not exists gate authorization :"gate_role";
alter schema gate owner to :"gate_role";
SELECT format('grant connect, create on database %I to %I', current_database(), :'gate_role') \gexec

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
alter table gate.approvals add column if not exists rule_ids text[];

alter table gate.decisions owner to :"gate_role";
alter table gate.chain_state owner to :"gate_role";
alter table gate.audit_anchors owner to :"gate_role";
alter table gate.approvals owner to :"gate_role";
alter sequence if exists gate.decisions_ordinal_seq owner to :"gate_role";

grant usage, create on schema gate to :"gate_role";
grant select, insert, update, delete on gate.decisions to :"gate_role";
grant select, insert, update, delete on gate.approvals to :"gate_role";
grant select, insert, update on gate.chain_state to :"gate_role";
grant select, insert on gate.audit_anchors to :"gate_role";
grant usage, select on all sequences in schema gate to :"gate_role";
