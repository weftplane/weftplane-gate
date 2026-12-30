// Command gate-retention is the explicit §4.2 operator retention action:
// drops gate.decisions and terminal gate.approvals older than the cutoff
// (default 24 months) after recording the prune boundary so the retained
// chain stays verifiable, and emits io.weftplane.audit.retention_pruned to
// Core. It never runs from a background loop: without --apply it only prints
// the counts it would drop.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/weftplane/weftplane-gate/internal/admission"
	"github.com/weftplane/weftplane-gate/internal/approval/pgstore"
	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/audit/pgaudit"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gate-retention:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("gate-retention", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "perform the prune (default dry-run: report counts only)")
	beforeRaw := fs.String("before", "", "RFC3339 cutoff (default: now minus --months)")
	months := fs.Int("months", 24, "retention window in months when --before is unset")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *months <= 0 {
		return errors.New("--months must be positive")
	}
	now := time.Now().UTC()
	cutoff := now.AddDate(0, -*months, 0)
	if *beforeRaw != "" {
		parsed, err := time.Parse(time.RFC3339, *beforeRaw)
		if err != nil {
			return fmt.Errorf("--before: %w", err)
		}
		cutoff = parsed.UTC()
	}
	if cutoff.After(now) {
		return errors.New("cutoff is in the future")
	}
	pgURL := os.Getenv("GATE_POSTGRES_URL")
	if pgURL == "" {
		return errors.New("GATE_POSTGRES_URL is required (retention operates on the durable Postgres stores)")
	}
	coreURL := strings.TrimRight(os.Getenv("GATE_CORE_URL"), "/")
	if *apply && coreURL == "" {
		return errors.New("GATE_CORE_URL is required with --apply: the prune must be audited in Core (io.weftplane.audit.retention_pruned)")
	}
	var client *http.Client
	if *apply {
		var err error
		client, err = admission.CoreTransport()
		if err != nil {
			return fmt.Errorf("core transport: %w", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pa, err := pgaudit.New(ctx, pgURL)
	if err != nil {
		return err
	}
	defer pa.Close()
	ps, err := pgstore.New(ctx, pgURL)
	if err != nil {
		return err
	}
	defer ps.Close()

	decisionCount, err := pa.CountDecisionsBefore(ctx, cutoff)
	if err != nil {
		return err
	}
	approvalCount, err := ps.CountApprovalsBefore(ctx, cutoff)
	if err != nil {
		return err
	}
	head, err := pa.HeadPtr()
	if err != nil {
		return err
	}
	summary := map[string]any{
		"apply":             *apply,
		"cutoff":            cutoff.Format(time.RFC3339),
		"decisionsEligible": decisionCount,
		"approvalsEligible": approvalCount,
		"chainLength":       head.Length,
		"head":              "sha256:" + hex.EncodeToString(head.Hash),
	}
	if !*apply {
		summary["dryRun"] = true
		summary["message"] = "dry-run: pass --apply to prune"
		return json.NewEncoder(os.Stdout).Encode(summary)
	}

	pr, err := pa.PruneDecisionsBefore(ctx, cutoff)
	if err != nil {
		return fmt.Errorf("prune decisions: %w", err)
	}
	approvalsPruned, err := ps.PruneApprovalsBefore(ctx, cutoff)
	if err != nil {
		return fmt.Errorf("decisions pruned (%d); prune approvals failed: %w", pr.Decisions, err)
	}
	after, err := pa.HeadPtr()
	if err != nil {
		return fmt.Errorf("decisions pruned (%d); head read failed: %w", pr.Decisions, err)
	}

	ev := audit.AuditEvent(audit.EventSource, audit.TypeAuditRetentionPruned, "", now, map[string]any{
		"cutoff":          cutoff.Format(time.RFC3339),
		"decisionsPruned": pr.Decisions,
		"approvalsPruned": approvalsPruned,
		"prunedLength":    pr.PrunedLen,
		"prunedHead":      "sha256:" + hex.EncodeToString(pr.HeadHash),
		"chainLength":     after.Length,
		"head":            "sha256:" + hex.EncodeToString(after.Hash),
		"retentionMonths": *months,
	})
	if err := (&audit.HTTPSink{URL: coreURL + audit.CoreEventsPath, Client: client}).Deliver(ctx, ev); err != nil {
		return fmt.Errorf("decisions pruned (%d), approvals pruned (%d), but retention event delivery failed: %w", pr.Decisions, approvalsPruned, err)
	}
	summary["decisionsPruned"] = pr.Decisions
	summary["approvalsPruned"] = approvalsPruned
	summary["prunedLength"] = pr.PrunedLen
	summary["chainLength"] = after.Length
	summary["head"] = "sha256:" + hex.EncodeToString(after.Hash)
	summary["eventId"] = ev.ID
	return json.NewEncoder(os.Stdout).Encode(summary)
}
