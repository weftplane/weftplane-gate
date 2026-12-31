// Package admission implements the C5 enforcement surface (docs/design-gate.md
// §5.1, §6.1-6.2): the admission webhook (deploy-admission, binding) and the
// advisory eval API (publish/promotion/deploy-precheck/fleet-preflight), both
// funneling through one run() that resolves inputs under per-input budgets,
// evaluates baseline ∪ packs, and writes the decision row ahead of the
// verdict (audit-write failure => deny, fail-closed-audit).
//
// Input sources are interfaces: real Core/Registry clients back production;
// stub sources serve tests and local development. Gate-local signature
// verification is real (internal/verify).
package admission

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/weftplane/weftplane-gate/internal/approval"
	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/kubecond"
	"github.com/weftplane/weftplane-gate/internal/metrics"
	"github.com/weftplane/weftplane-gate/internal/policy"
	"github.com/weftplane/weftplane-gate/internal/runtimepolicy"
	"github.com/weftplane/weftplane-gate/internal/verify"
)

// Per-input budget (§6.2 step 2): an input that misses its budget marks its
// dependent rules unevaluated (realized here as a hard deny naming the
// input, §5.1 deny shapes).
const inputBudget = 2 * time.Second

// evalBudget bounds ALL input resolution for one admission: the inputs run
// sequentially, so without a shared deadline six 2 s per-input budgets sum
// past the VWC's 10 s timeout — the apiserver would abort before Gate could
// return its own fail-closed deny (naming the unevaluated rules). 8 s
// leaves ~2 s for the write-ahead record and the response; that margin is
// an estimate, not a guarantee: the audit/approval stores carry their own
// 5 s per-op internal timeouts, so a contended store can still overrun the
// VWC timeout — the apiserver then denies fail-closed without Gate's own
// message.
const evalBudget = 8 * time.Second

// ErrNoQuota reports that the workspace has no quota configured for the
// kind — distinct from an unavailable snapshot (which denies): v0.x treats
// an absent quota as no bound (Core is the quota authority).
var ErrNoQuota = errors.New("no quota configured")

// IdentitySource resolves the admission identity via the Core mapping.
// Unmapped identities flow to the baseline identity-mapped deny.
type IdentitySource interface {
	Resolve(ctx context.Context, principal string) (policy.Identity, error)
}

// RecordSource serves the Registry-recorded artifact facts (§3.3: C2 reads)
// for a repo@digest. Errors deny fail-closed-inputs.
type RecordSource interface {
	Record(ctx context.Context, workspace, repo, digest string) (policy.Artifact, error)
}

// QuotaSource serves the Core quota snapshot. The principal rides
// along so the Core client can send it for re-derivation; the
// workspace is the identity-mapped one.
type QuotaSource interface {
	Snapshot(ctx context.Context, principal, workspace, kind string) (policy.Quota, error)
}

// Verifier is Gate-local verification (§5.8) — satisfied by *verify.Verifier.
type Verifier interface {
	VerifyDigest(ctx context.Context, repo, digest string) (verify.Result, error)
}

// DecisionWriter is the write-ahead decision sink — *audit.Store. Exposed as
// an interface so tests can force audit-write failures (fail-closed-audit).
type DecisionWriter interface {
	Append(*audit.Decision) error
}

// Gate is the C5 evaluator behind both the webhook and the eval API.
type Gate struct {
	Engine   *policy.Engine
	Identity IdentitySource
	Records  RecordSource
	Quotas   QuotaSource
	Verifier Verifier
	Writer   DecisionWriter

	// Approvals serves the C6 approval workflow (§5.6). Nil mounts the
	// surface but every call fails closed — decisions refuse until the
	// identity/eligibility checks are wired.
	Approvals *approval.Service

	// Conditions stamps the §6.4 PolicyCompliant condition on the operator
	// CRs (post-admission, never during). Nil = writer
	// off — a require-approval verdict then parks forever (fail-closed;
	// main warns loudly).
	Conditions *kubecond.Writer

	// PolicyDocs is the compiled runtime-policy map (§5.9). Nil = no
	// distribution: nothing compiles, nothing serves (fail-closed both
	// ways — the Gateway denies policy-unavailable).
	PolicyDocs *runtimepolicy.Map

	// Namespaces resolves the namespace-class dimension (OQ-studio-10)
	// from the live Namespace object. Nil = no resolution: every request
	// is non-sandbox and the approval flow is untouched (fail-closed).
	Namespaces NamespaceSource

	// Now is overridable for tests.
	Now func() time.Time

	// GateSA is Gate's own service account (self-write short-circuit, §5.1).
	GateSA string

	// DisableEnforcement is gate.enforced=false (§3.2, §7.3): binding
	// admissions evaluate and record advisory rows with would_decision but
	// always allow. main prints a loud security warning when set.
	DisableEnforcement bool

	// AnchorFreshness fails admission closed when the audit head has been
	// unanchored past the bounded grace window (§4.2). Nil disables the check.
	AnchorFreshness func() error

	// Metrics is the optional §9 metric set (nil in tests/local dev).
	Metrics *metrics.Gate
}

// Evaluation is the trimmed input for one evaluation, shared by the webhook
// path (deploy-admission, binding) and the eval API (advisory points).
type Evaluation struct {
	EvalPoint string
	Advisory  bool
	// DryRun marks an apiserver dry-run admission: the verdict is evaluated
	// and returned, but every side effect (decision row, approval bind,
	// condition stamp, runtime-doc compile) is skipped. The VWC declares
	// sideEffects: NoneOnDryRun to match.
	DryRun     bool
	RequestID  string
	Username   string
	Operation  string
	Kind       string
	Subject    audit.Subject
	Workspace  string
	SpecDigest string
	Repo       string
	Digest     string
	Object     json.RawMessage
}

// deleting reports whether the reviewed object carries metadata.deletionTimestamp.
// Deleting a finalized CR is an UPDATE through the webhook: admission still
// evaluates it, but the CR is gone before an async condition stamp can land, so
// stamps are skipped instead of logging a spurious missed-stamp window.
func (ev *Evaluation) deleting() bool {
	if len(ev.Object) == 0 {
		return false
	}
	var m struct {
		Metadata struct {
			DeletionTimestamp *string `json:"deletionTimestamp"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(ev.Object, &m); err != nil {
		return false
	}
	return m.Metadata.DeletionTimestamp != nil && *m.Metadata.DeletionTimestamp != ""
}

// Verdict is the outcome of one run: the decision plus everything the two
// response surfaces need.
type Verdict struct {
	Decision      string
	RuleIDs       []string
	WouldDecision string
	WouldRuleIDs  []string
	WouldReason   string
	Reason        string
	Severity      string
	Message       string
	DecisionID    string
	PolicySetHash string
}

// run evaluates one request end-to-end (§6.1 steps 1-5). The returned
// verdict is recorded write-ahead on the enforcing path; advisory evals
// record advisory rows; a dry-run admission (ev.DryRun) skips every write
// (row, approval bind, condition stamp, runtime-doc compile) and answers
// with the evaluated verdict alone.
func (g *Gate) run(ctx context.Context, ev *Evaluation) (verdict *Verdict, err error) {
	started := time.Now()
	binding := !ev.Advisory
	if g.Now == nil {
		g.Now = time.Now
	}
	defer func() {
		if g.Metrics == nil || (verdict != nil && verdict.Reason == ReasonSelfWrite) {
			return
		}
		if binding {
			g.Metrics.ObserveAdmission(time.Since(started))
		}
		if verdict == nil {
			return
		}
		if verdict.WouldReason != "" {
			g.Metrics.RecordDecision("would-"+verdict.WouldDecision, ev.EvalPoint, verdict.WouldRuleIDs, verdict.WouldReason)
			return
		}
		if ev.Advisory {
			g.Metrics.RecordDecision("would-"+verdict.Decision, ev.EvalPoint, verdict.RuleIDs, verdict.Reason)
		} else {
			g.Metrics.RecordDecision(verdict.Decision, ev.EvalPoint, verdict.RuleIDs, verdict.Reason)
		}
		if verdict.WouldDecision != "" {
			g.Metrics.RecordDecision("would-"+verdict.WouldDecision, ev.EvalPoint, verdict.WouldRuleIDs, wouldReasonFor(verdict.WouldDecision))
		}
	}()
	// Every verdict is written ahead, and the ledger requires a
	// request_id (§5.5): mint one when the caller omitted it.
	if ev.RequestID == "" {
		ev.RequestID = audit.NewUUIDv7()
	}

	// Self-write short-circuit (§5.1): Gate's own condition/
	// annotation patches would re-trigger the webhook on every status
	// write; RBAC confines the SA to those writes, so skip — allow, no
	// decision row (the §4.1 reason enum has no self-write value). The
	// writer only ever UPDATEs status subresources, so CREATE never
	// qualifies: a body-supplied username (the review is cert-less) cannot
	// use this path to skip evaluation of a create. Residual: a forged
	// UPDATE review naming the gate SA still short-circuits — the
	// NetworkPolicy on 9443/9444 is the control, and it confines callers
	// only when apiserverIngressCIDRs is pinned to the apiserver (the
	// chart ships fail-closed empty CIDR lists: set them on real installs).
	if !ev.Advisory && ev.Operation == "UPDATE" && ev.Username == g.GateSA && matchedKind(ev.Kind) {
		return &Verdict{Decision: audit.DecisionAllow, Reason: ReasonSelfWrite, Message: "self-write short-circuit"}, nil
	}

	// §4.2 anchoring freshness: an unanchored head past the bounded grace
	// window fails binding admission closed (the audit chain is no longer
	// externally verifiable).
	if g.AnchorFreshness != nil && !ev.Advisory {
		if err := g.AnchorFreshness(); err != nil {
			v := &Verdict{
				Decision:      audit.DecisionDeny,
				RuleIDs:       []string{},
				Reason:        audit.ReasonFailClosedAudit,
				Severity:      "critical",
				Message:       "audit chain unanchored beyond grace window: " + err.Error(),
				PolicySetHash: g.Engine.PolicySetHash(),
			}
			g.enforce(ev, v)
			if ev.DryRun {
				return v, nil
			}
			id, rerr := g.recordDenied(ev, v, map[string]any{"anchorFreshness": err.Error()})
			if rerr != nil {
				return &Verdict{Decision: audit.DecisionDeny, Reason: audit.ReasonFailClosedAudit, Severity: "critical",
					Message: "audit write failed; denying fail-closed (S2.7)"}, nil
			}
			v.DecisionID = id
			return v, nil
		}
	}

	// One shared budget for the sequential input fan-in (see evalBudget).
	evalCtx, cancelEval := context.WithTimeout(ctx, evalBudget)
	defer cancelEval()

	in := &policy.Inputs{
		Request: policy.Request{
			Operation:  ev.Operation,
			Kind:       ev.Kind,
			Namespace:  ev.Subject.Namespace,
			Name:       ev.Subject.Name,
			Username:   ev.Username,
			SpecDigest: ev.SpecDigest,
			Object:     ev.Object,
		},
		Now:       g.Now(),
		EvalPoint: ev.EvalPoint,
	}

	// (1) identity. Failure denies fail-closed-inputs.
	idCtx, cancelID := context.WithTimeout(evalCtx, inputBudget)
	defer cancelID()
	identity, err := g.Identity.Resolve(idCtx, ev.Username)
	if err != nil {
		return g.denyInputsUnavailable(ev, "identity mapping", []string{policy.RuleIdentityMapped}, err)
	}
	in.Identity = identity
	// The workspace comes from the identity mapping —
	// the webhook path carries none. Publish pre-checks from Core carry the
	// workspace name and the actor is a Core principal, not a k8s principal,
	// so an unmapped identity keeps the supplied workspace for the record.
	if identity.Workspace != "" {
		ev.Workspace = identity.Workspace
	}

	// (OQ-studio-10) Namespace-class resolution: the sandbox class comes
	// from the operator's label on the live Namespace object — never from
	// the request object — and resolution is fail-closed: an unresolved
	// context is non-sandbox, so approval requirements stay enforced.
	if g.Namespaces != nil && ev.Subject.Namespace != "" {
		nsCtx, cancelNS := context.WithTimeout(evalCtx, inputBudget)
		sandbox, nsErr := g.Namespaces.Sandbox(nsCtx, ev.Subject.Namespace)
		cancelNS()
		if nsErr != nil {
			slog.Warn("namespace class unresolved; approval requirements stay enforced",
				"namespace", ev.Subject.Namespace, "err", nsErr)
		}
		in.Sandbox = nsErr == nil && sandbox
		if ev.Kind == "AgentDefinition" && !in.Sandbox {
			slog.Info("definition admission resolved non-sandbox; sandbox compile will not fire",
				"namespace", ev.Subject.Namespace, "unresolved", nsErr != nil)
		}
	}

	// Format-validate wire inputs before any downstream use.
	if ev.Digest != "" && !boundaryDigestRe.MatchString(ev.Digest) {
		return g.denyInputInvalid(ev, "artifact digest is malformed (want sha256:<64 hex>)")
	}
	if ev.Repo != "" && !boundaryRepoRe.MatchString(ev.Repo) {
		return g.denyInputInvalid(ev, "artifact repository name is malformed")
	}

	// Digestless requests (pinless-inline definitions, remote/stdio
	// MCPArtifacts) have no artifact to look up or verify — fetching or
	// verifying would fail-closed on the empty key; the baseline skips
	// its registry-view checks for them instead.
	digestless := policy.DigestlessArtifact(ev.Kind, ev.SpecDigest, ev.Object)

	// (2) Registry-recorded facts (C2 read).
	var record policy.Artifact
	if !digestless {
		recCtx, cancelRec := context.WithTimeout(evalCtx, inputBudget)
		defer cancelRec()
		var err error
		record, err = g.Records.Record(recCtx, ev.Workspace, ev.Repo, ev.Digest)
		if err != nil {
			return g.denyInputsUnavailable(ev, "registry artifact record",
				[]string{policy.RulePublishCommitted, policy.RuleNotTombstoned, policy.RuleDeployVisible}, err)
		}
		in.Artifact = record
		in.Artifact.Workspace = ev.Workspace
	}

	// (3) Quota snapshot; no configured quota is an unbounded pass.
	qCtx, cancelQ := context.WithTimeout(evalCtx, inputBudget)
	defer cancelQ()
	quota, err := g.Quotas.Snapshot(qCtx, ev.Username, ev.Workspace, ev.quotaKind())
	if err != nil && !errors.Is(err, ErrNoQuota) {
		return g.denyInputsUnavailable(ev, "quota snapshot", []string{policy.RuleQuotaWithin}, err)
	}
	if errors.Is(err, ErrNoQuota) {
		quota = policy.Quota{Kind: ev.quotaKind(), Max: quotaUnbounded, StaleSeconds: 0}
	}
	in.Quota = quota

	if g.Metrics != nil {
		if !digestless {
			g.Metrics.SetInputStaleness("registry", float64(record.StaleSeconds))
			if cr, ok := g.Records.(interface{ CacheHitRatio() float64 }); ok {
				g.Metrics.SetPublishStateCacheHitRatio(cr.CacheHitRatio())
			}
		}
		g.Metrics.SetInputStaleness("quota", float64(quota.StaleSeconds))
	}

	// (4) Gate-local verification (§5.8) — the authoritative signature
	// path; Registry cosignStatus rides along as corroborating evidence.
	// Skipped for digestless requests: there is no digest to verify, and
	// an error row would misrecord cosign "error" on references that
	// carry no artifact. Packs evaluating signatureVerified still deny
	// (unevaluated → deny). Verification rides the same per-input
	// budget (§6.2 step 2): a slow registry must not stall admission
	// past the VWC timeout — an expired budget is a verify error, which
	// dependent rules deny unevaluated.
	if !digestless {
		vCtx, cancelV := context.WithTimeout(evalCtx, inputBudget)
		vr, err := g.Verifier.VerifyDigest(vCtx, ev.Repo, ev.Digest)
		cancelV()
		if err != nil {
			vr = verify.Result{Status: verify.StatusError, Findings: []string{err.Error()}, CheckedAt: in.Now.Format(time.RFC3339)}
		}
		in.VerifyResult = vr
	}

	// Referral signatures (§5.8.6): verify every internal referral's
	// resolved digest; missing results deny via the baseline. One shared
	// budget bounds the WHOLE loop — per-referral budgets would let a
	// wide object stall admission past the VWC timeout.
	in.ReferralResults = map[string]verify.Result{}
	if len(record.Referrals) > 0 {
		rCtx, cancelR := context.WithTimeout(evalCtx, inputBudget)
		defer cancelR()
		for _, ref := range record.Referrals {
			if !internalKind(ref.Kind) || ref.ResolvedDigest == externalDigest {
				continue
			}
			rr, err := g.Verifier.VerifyDigest(rCtx, ref.Repo, ref.ResolvedDigest)
			if err != nil {
				rr = verify.Result{Status: verify.StatusError, Findings: []string{err.Error()}, CheckedAt: in.Now.Format(time.RFC3339)}
			}
			in.ReferralResults[ref.ResolvedDigest] = rr
		}
	}

	// (3) evaluate baseline ∪ packs (§5.2).
	res, err := g.Engine.Evaluate(in)
	if err != nil {
		return g.denyEvalError(ev, res, fmt.Sprintf("policy evaluation failed: %s", err))
	}

	v := &Verdict{
		Decision:      res.Decision,
		RuleIDs:       res.RuleIDs,
		WouldDecision: res.WouldDecision,
		WouldRuleIDs:  res.WouldRuleIDs,
		PolicySetHash: res.PolicySetHash,
		Severity:      res.Severity,
	}
	v.Reason = reasonFor(res)
	v.Message = messageFor(res)
	g.enforce(ev, v)

	// (§6.4 binding) A require-approval verdict on the enforcing path binds
	// its approval BEFORE the decision row records: an unbound pause would
	// deadlock the deploy with nothing to decide, and the row's evidence
	// carries the approval id. Binding failure denies fail-closed (the
	// require-approval row is never left standing alone).
	decisionID := ""
	approvalID := ""
	if v.Decision == audit.DecisionRequireApproval && !ev.Advisory && !ev.DryRun && res.Approval != nil {
		decisionID = audit.NewUUIDv7()
		var bindErr error
		approvalID, bindErr = g.bindApproval(ev, res, decisionID)
		if bindErr != nil {
			return g.denyEvalError(ev, res, "approval binding failed: "+bindErr.Error())
		}
	}

	// (4) write-ahead decision row — before the verdict is returned. A
	// dry-run admission skips it (and the condition stamp and compiles
	// below): the review is answered but Gate state is untouched, matching
	// the VWC's sideEffects: NoneOnDryRun declaration.
	if !ev.DryRun {
		decisionID, err = g.record(ev, in, res, v, decisionID, approvalID)
		if err != nil {
			return &Verdict{
				Decision: audit.DecisionDeny,
				RuleIDs:  append([]string{}, res.RuleIDs...),
				Reason:   audit.ReasonFailClosedAudit,
				Severity: "critical",
				Message:  "audit write failed; denying fail-closed (S2.7)",
			}, nil
		}
		v.DecisionID = decisionID
	}
	// §4.11 matrix: a plain enforcing allow stamps True/PolicyAllowed — the
	// positive signal the operator renders on (absent = no render under
	// --policy-gate). Upsert semantics flip a previously-parked CR whose
	// re-admission now allows. Advisory evals stamp nothing.
	if v.Decision == audit.DecisionAllow && !ev.Advisory && !ev.DryRun && !ev.deleting() && g.Conditions != nil && matchedKind(ev.Kind) {
		g.Conditions.AllowedAsync(ev.Kind, ev.Subject.Namespace, ev.Subject.Name, v.RuleIDs)
	}
	// §5.9 compile-at-allow: an enforcing AgentRelease allow mints the
	// runtime document keyed by the artifact pin — the same value the row
	// records (ev.Digest) — under the set hash + decision id just stamped.
	// Async like the condition fan-out: a compile failure leaves the pin
	// UNSERVED (the Gateway denies policy-unavailable — fail-closed) and
	// logs; the admit itself is unaffected. Sandbox-context allows skip it
	// (F-1): the workload is ephemeral and its claim must never poison the
	// production pin ledger — no claim, no document, no distribution row;
	// the boot re-derivation excludes their rows to match.
	if v.Decision == audit.DecisionAllow && !ev.Advisory && !ev.DryRun && g.PolicyDocs != nil &&
		ev.Kind == "AgentRelease" && ev.Digest != "" && !in.Sandbox {
		go g.compilePolicy(ev, v)
	}
	// §5.10 sandbox data path: a sandbox-class definition allow mints the
	// run's document into the sandbox partition, keyed by the definition
	// digest the SandboxRun carried (the annotation on the materialized
	// CR). The F-1 skip stands for release subjects — only the definition
	// compiles, and never through the production Claim ledger. Async like
	// the production compile: a refusal leaves the digest UNSERVED (the
	// Gateway denies policy-unavailable — fail-closed) and logs.
	if v.Decision == audit.DecisionAllow && !ev.Advisory && !ev.DryRun && g.PolicyDocs != nil &&
		in.Sandbox && ev.Kind == "AgentDefinition" {
		go g.compileSandboxPolicy(ev, v)
	}
	return v, nil
}

// compilePolicy mints the document version for this allow and records the
// runtime-distribution audit row (one per compiled version, carrying the
// source decision linkage). Never fails the caller: the pin simply stays
// unserved until the next allow.
func (g *Gate) compilePolicy(ev *Evaluation, v *Verdict) {
	// A shared artifact pin (two releases on one digest) denies on
	// collision: any served document would bind a wrong releaseRef and
	// workspace to one of the subjects. Claim through the same chokepoint
	// Hydrate uses — a second distinct claimant marks the pin ambiguous
	// and it refuses for EVERY claimant, including earlier documents.
	subject := ev.Subject.Namespace + "/" + ev.Subject.Name
	if !g.PolicyDocs.Claim(ev.Digest, subject) {
		slog.Warn("runtimepolicy: artifact pin claimed by multiple releases; document stays unserved",
			"namespace", ev.Subject.Namespace, "name", ev.Subject.Name)
		return
	}
	doc, err := runtimepolicy.Compile(runtimepolicy.CompileInput{
		SubjectKind:   ev.Kind,
		Namespace:     ev.Subject.Namespace,
		Name:          ev.Subject.Name,
		ArtifactPin:   ev.Digest,
		PolicySetHash: v.PolicySetHash,
		DecisionID:    v.DecisionID,
		Workspace:     ev.Workspace,
	})
	if err != nil {
		slog.Warn("runtimepolicy: compile failed; pin stays unserved", "kind", ev.Kind,
			"namespace", ev.Subject.Namespace, "name", ev.Subject.Name, "err", err)
		if g.Metrics != nil {
			g.Metrics.IncPolicyCompileError()
		}
		return
	}
	g.PolicyDocs.Put(ev.Digest, doc, ev.Subject.Namespace+"/"+ev.Subject.Name)
	if err := g.recordPolicyCompiled(ev, v, doc); err != nil {
		slog.Warn("runtimepolicy: distribution row failed (the document serves; the compile row is lost)",
			"namespace", ev.Subject.Namespace, "name", ev.Subject.Name, "err", err)
	}
}

// recordPolicyCompiled appends the §5.9 compile-audit row: eval_point
// runtime-distribution, the release as subject, the pin as artifact
// digest, and the source decision linkage in request_id + evidence.
func (g *Gate) recordPolicyCompiled(ev *Evaluation, v *Verdict, doc []byte) error {
	hash, err := policySetHashBytes(v.PolicySetHash)
	if err != nil {
		return err
	}
	evidence, err := audit.Canonicalize(map[string]any{
		"sourceDecisionId": v.DecisionID,
		"documentDigest":   runtimepolicy.DocumentDigest(doc),
	})
	if err != nil {
		return err
	}
	return g.Writer.Append(&audit.Decision{
		EvalPoint:      audit.EvalRuntimeDistribution,
		Decision:       audit.DecisionAllow,
		Reason:         audit.ReasonPolicyCompiled,
		RuleIDs:        []string{},
		PolicySetHash:  hash,
		RequestID:      v.DecisionID,
		SubjectKind:    ev.Kind,
		SubjectNS:      ev.Subject.Namespace,
		SubjectName:    ev.Subject.Name,
		ArtifactDigest: ev.Digest,
		WorkspaceID:    ev.Workspace,
		Evidence:       evidence,
	})
}

// sandboxDigestAnnotations is the dual-form carrier for the run's
// definition digest on the materialized definition CR (the prefixed form
// is the operator's CR-annotation convention; the bare form mirrors the
// pin annotations' dual read). Deliberately NOT a pinAnnotations member:
// a present pin gates on a spec digest the frozen AgentDefinitionSpec
// cannot carry, so reusing it would flip the digestless-definition
// baseline to deny.
var sandboxDigestAnnotations = []string{"annotations.weftplane.io/sandbox-digest", "weftplane.io/sandbox-digest"}

// sandboxDefinition extracts the digest carrier and the definition's
// model profile from the admitted object (the definition rides the spec
// — the operator's "the definition is the spec JSON" convention).
func sandboxDefinition(obj json.RawMessage) (digest string, provider, model string, err error) {
	var wire struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Spec struct {
			ModelProfile struct {
				Provider string `json:"provider"`
				Model    string `json:"model"`
			} `json:"modelProfile"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(obj, &wire); err != nil {
		return "", "", "", err
	}
	for _, k := range sandboxDigestAnnotations {
		if v, ok := wire.Metadata.Annotations[k]; ok && v != "" {
			digest = v
			break
		}
	}
	return digest, wire.Spec.ModelProfile.Provider, wire.Spec.ModelProfile.Model, nil
}

// compileSandboxPolicy mints the sandbox-class document for the run's
// inline definition. The digest is the SandboxRun's spec.definitionDigest
// (boundary-validated like any wire digest); the install goes to the
// sandbox partition — PutSandbox, never Claim — so the shared production
// ledger is untouched and a digest shared by many runs stays unambiguous.
func (g *Gate) compileSandboxPolicy(ev *Evaluation, v *Verdict) {
	digest, provider, model, err := sandboxDefinition(ev.Object)
	if err != nil {
		slog.Warn("runtimepolicy: sandbox definition unreadable; digest stays unserved",
			"namespace", ev.Subject.Namespace, "name", ev.Subject.Name, "err", err)
		if g.Metrics != nil {
			g.Metrics.IncPolicyCompileError()
		}
		return
	}
	if digest == "" {
		slog.Warn("runtimepolicy: sandbox definition carries no sandbox-digest annotation; digest stays unserved",
			"namespace", ev.Subject.Namespace, "name", ev.Subject.Name)
		return
	}
	if !boundaryDigestRe.MatchString(digest) {
		slog.Warn("runtimepolicy: sandbox digest malformed; digest stays unserved",
			"namespace", ev.Subject.Namespace, "name", ev.Subject.Name)
		return
	}
	doc, err := runtimepolicy.CompileSandbox(runtimepolicy.SandboxInput{
		Namespace:     ev.Subject.Namespace,
		Name:          ev.Subject.Name,
		Digest:        digest,
		Provider:      provider,
		Model:         model,
		PolicySetHash: v.PolicySetHash,
		DecisionID:    v.DecisionID,
	})
	if err != nil {
		slog.Warn("runtimepolicy: sandbox compile failed; digest stays unserved", "kind", ev.Kind,
			"namespace", ev.Subject.Namespace, "name", ev.Subject.Name, "err", err)
		if g.Metrics != nil {
			g.Metrics.IncPolicyCompileError()
		}
		return
	}
	g.PolicyDocs.PutSandbox(digest, doc)
	slog.Info("runtimepolicy: sandbox document compiled and serving",
		"digest", digest, "namespace", ev.Subject.Namespace, "name", ev.Subject.Name,
		"provider", provider, "model", model)
	if err := g.recordSandboxPolicyCompiled(ev, v, digest, doc, provider, model); err != nil {
		slog.Warn("runtimepolicy: sandbox distribution row failed (the document serves; the compile row is lost)",
			"namespace", ev.Subject.Namespace, "name", ev.Subject.Name, "err", err)
	}
}

// recordSandboxPolicyCompiled appends the sandbox compile-audit row: the
// §5.9 distribution shape with the class stamp and the compiled
// constraint set in evidence — the inputs a future boot path re-derives
// the document from (sandbox docs are live-compiled only in v0.x; the
// boot re-derivation for them is not built, and the production boot path
// excludes sandbox-stamped rows regardless).
func (g *Gate) recordSandboxPolicyCompiled(ev *Evaluation, v *Verdict, digest string, doc []byte, provider, model string) error {
	hash, err := policySetHashBytes(v.PolicySetHash)
	if err != nil {
		return err
	}
	evidence, err := audit.Canonicalize(map[string]any{
		"sourceDecisionId": v.DecisionID,
		"documentDigest":   runtimepolicy.DocumentDigest(doc),
		"namespaceClass":   "sandbox",
		"modelAllowlist":   []any{model},
		"provider":         provider,
	})
	if err != nil {
		return err
	}
	return g.Writer.Append(&audit.Decision{
		EvalPoint:      audit.EvalRuntimeDistribution,
		Decision:       audit.DecisionAllow,
		Reason:         audit.ReasonPolicyCompiled,
		RuleIDs:        []string{},
		PolicySetHash:  hash,
		RequestID:      v.DecisionID,
		SubjectKind:    ev.Kind,
		SubjectNS:      ev.Subject.Namespace,
		SubjectName:    ev.Subject.Name,
		ArtifactDigest: digest,
		WorkspaceID:    ev.Workspace,
		Evidence:       evidence,
	})
}

// quotaUnbounded is the Max used when a workspace has no quota configured.
const quotaUnbounded = 1 << 62

// Boundary validation: digests and repository names coming
// off the wire are checked against their format contracts before they
// reach record keys, URL paths, or cache keys. Digest is the full
// sha256:<64 hex> pattern; repo is the distribution-reference repository
// grammar (lowercase alphanumerics with . _ __ - separators, slash-
// separated path components).
var (
	boundaryDigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	boundaryRepoRe   = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)
)

// ReasonSelfWrite marks the short-circuit verdict (never recorded; not a
// §4.1 reason enum value — it never reaches the store).
const ReasonSelfWrite = "self-write"

const externalDigest = "sha256:external"

var internalKinds = map[string]bool{"skill": true, "prompt": true, "mcp": true, "subAgent": true}

func internalKind(kind string) bool { return internalKinds[kind] }

// matchedKind mirrors the VWC rule set (§5.1): the three artifact-bearing
// kinds on CREATE/UPDATE.
var matchedKinds = map[string]bool{"AgentRelease": true, "AgentDefinition": true, "MCPArtifact": true}

func matchedKind(kind string) bool { return matchedKinds[kind] }

// enforce applies the gate.enforced=false fail-open-by-config transform: the
// evaluated decision is preserved as would_decision, the binding verdict
// becomes an allow, and the row is recorded advisory. No approval, condition,
// or runtime-policy side effect fires.
func (g *Gate) enforce(ev *Evaluation, v *Verdict) {
	if !g.DisableEnforcement || ev.Advisory {
		return
	}
	ev.Advisory = true
	wouldDecision, wouldRuleIDs, wouldReason := v.Decision, v.RuleIDs, v.Reason
	v.Decision = audit.DecisionAllow
	v.RuleIDs = []string{}
	v.WouldDecision = wouldDecision
	v.WouldRuleIDs = wouldRuleIDs
	v.WouldReason = wouldReason
	v.Reason = audit.ReasonApproved
	v.Message = "enforcement disabled (gate.enforced=false); policy would have: " + wouldDecision
}

func wouldReasonFor(decision string) string {
	switch decision {
	case audit.DecisionDeny:
		return audit.ReasonPolicyDeny
	case audit.DecisionRequireApproval:
		return audit.ReasonApprovalPending
	default:
		return audit.ReasonApproved
	}
}

// denyInputsUnavailable is the §5.1 fail-closed deny shape: name the
// unavailable input and the unevaluated rules.
func (g *Gate) denyInputsUnavailable(ev *Evaluation, input string, rules []string, cause error) (*Verdict, error) {
	v := &Verdict{
		Decision:      audit.DecisionDeny,
		RuleIDs:       rules,
		Reason:        audit.ReasonFailClosedInputs,
		Severity:      "critical",
		Message:       fmt.Sprintf("policy could not be evaluated: %s unavailable; unevaluated rules: %s", input, strings.Join(rules, ", ")),
		PolicySetHash: g.Engine.PolicySetHash(),
	}
	g.enforce(ev, v)
	if ev.DryRun {
		return v, nil
	}
	id, err := g.recordInputsDenied(ev, v, cause)
	if err != nil {
		return &Verdict{Decision: audit.DecisionDeny, Reason: audit.ReasonFailClosedAudit, Severity: "critical",
			Message: "audit write failed; denying fail-closed (S2.7)"}, nil
	}
	v.DecisionID = id
	return v, nil
}

// denyEvalError covers policy context-assembly failures (e.g. object JSON).
func (g *Gate) denyEvalError(ev *Evaluation, res *policy.Result, msg string) (*Verdict, error) {
	v := &Verdict{
		Decision: audit.DecisionDeny,
		Reason:   audit.ReasonFailClosedError,
		Severity: "critical",
		Message:  msg,
	}
	if res != nil {
		v.RuleIDs = res.RuleIDs
		v.PolicySetHash = res.PolicySetHash
	} else {
		v.PolicySetHash = g.Engine.PolicySetHash()
	}
	g.enforce(ev, v)
	if ev.DryRun {
		return v, nil
	}
	id, err := g.recordDenied(ev, v, nil)
	if err != nil {
		return &Verdict{Decision: audit.DecisionDeny, Reason: audit.ReasonFailClosedAudit, Severity: "critical",
			Message: "audit write failed; denying fail-closed (S2.7)"}, nil
	}
	v.DecisionID = id
	return v, nil
}

// denyInputInvalid is the fail-closed deny for inputs violating their
// format contract: the explicit cause satisfies §5.1's deny shape
// (evaluation never started, so no rules are named).
func (g *Gate) denyInputInvalid(ev *Evaluation, msg string) (*Verdict, error) {
	v := &Verdict{
		Decision:      audit.DecisionDeny,
		Reason:        audit.ReasonFailClosedInputs,
		Severity:      "critical",
		Message:       "policy could not be evaluated: " + msg,
		PolicySetHash: g.Engine.PolicySetHash(),
	}
	g.enforce(ev, v)
	if ev.DryRun {
		return v, nil
	}
	id, err := g.recordDenied(ev, v, map[string]any{"inputRejected": msg})
	if err != nil {
		return &Verdict{Decision: audit.DecisionDeny, Reason: audit.ReasonFailClosedAudit, Severity: "critical",
			Message: "audit write failed; denying fail-closed (S2.7)"}, nil
	}
	v.DecisionID = id
	return v, nil
}

func reasonFor(res *policy.Result) string {
	if len(res.Baseline) > 0 {
		return audit.ReasonBaseline
	}
	switch res.Decision {
	case audit.DecisionDeny:
		if len(res.RuleIDs) == 1 && res.RuleIDs[0] == policy.RuleDefaultDeny {
			return audit.ReasonBaseline
		}
		if len(res.Unevaluated) > 0 {
			return audit.ReasonFailClosedError
		}
		return audit.ReasonPolicyDeny
	case audit.DecisionRequireApproval:
		return audit.ReasonApprovalPending
	default:
		return audit.ReasonApproved
	}
}

// messageFor renders the §5.1 deny shapes; allow messages are informational.
func messageFor(res *policy.Result) string {
	switch res.Decision {
	case audit.DecisionAllow:
		return "allowed by policy"
	case audit.DecisionRequireApproval:
		return "require-approval: " + strings.Join(res.RuleIDs, "; ")
	}
	if len(res.Baseline) > 0 {
		causes := make([]string, 0, len(res.Baseline))
		for _, d := range res.Baseline {
			causes = append(causes, d.RuleID+" ("+d.Cause+")")
		}
		if containsID(res.RuleIDs, policy.RulePublishCommitted) {
			return "policy-pending: denied by baseline: " + strings.Join(causes, "; ")
		}
		return "denied by baseline: " + strings.Join(causes, "; ")
	}
	if len(res.RuleIDs) == 1 && res.RuleIDs[0] == policy.RuleDefaultDeny {
		return "denied by policy: gate.baseline.default-deny (no matching policy for this action)"
	}
	if len(res.Unevaluated) > 0 {
		ids := make([]string, 0, len(res.Unevaluated))
		for _, u := range res.Unevaluated {
			ids = append(ids, u.RuleID)
		}
		return "policy could not be evaluated: rule evaluation failed; unevaluated rules: " + strings.Join(ids, ", ")
	}
	return "denied by policy: " + strings.Join(res.RuleIDs, "; ")
}

func containsID(ids []string, id string) bool {
	for _, i := range ids {
		if i == id {
			return true
		}
	}
	return false
}

// quotaKind maps the object kind to Core's quota dimension: releases are
// the only dimension Core serves today; every other kind asks by its own
// kind string, which Core answers CodeNotFound (unknown quota kind) — the
// seam's unbounded pass — keeping the dimension truthful and forward-
// compatible (a future Core dimension activates with no gate change). It
// must never return "": the baseline treats an empty quota Kind as broken
// evaluation and denies (structural, not policy).
func (ev *Evaluation) quotaKind() string {
	if ev.Kind == "AgentRelease" {
		return "releases"
	}
	return ev.Kind
}

// Admit is the binding webhook path (§5.1): eval point deploy-admission.
func (g *Gate) Admit(ctx context.Context, ev *Evaluation) (*Verdict, error) {
	ev.EvalPoint = audit.EvalDeployAdmission
	ev.Advisory = false
	return g.run(ctx, ev)
}

// Evaluate is the advisory eval API (§6.2): eval points
// publish/promotion/deploy-precheck/fleet-preflight, rows recorded advisory.
func (g *Gate) Evaluate(ctx context.Context, ev *Evaluation) (*Verdict, error) {
	ev.Advisory = true
	return g.run(ctx, ev)
}

// record builds the §4.1 decision row and appends it to the write-ahead
// chain, returning the store-assigned decision ID.
func (g *Gate) record(ev *Evaluation, in *policy.Inputs, res *policy.Result, v *Verdict, decisionID, approvalID string) (string, error) {
	d := &audit.Decision{
		EvalPoint:      ev.EvalPoint,
		Advisory:       ev.Advisory,
		Decision:       v.Decision,
		WouldDecision:  v.WouldDecision,
		RuleIDs:        v.RuleIDs,
		PolicyIDs:      g.Engine.PolicyIDs(v.RuleIDs),
		Severity:       v.Severity,
		RequestID:      ev.RequestID,
		SubjectKind:    ev.Subject.Kind,
		SubjectNS:      ev.Subject.Namespace,
		SubjectName:    ev.Subject.Name,
		ArtifactDigest: ev.Digest,
		WorkspaceID:    ev.Workspace,
		PrincipalID:    in.Identity.Principal,
		Reason:         v.Reason,
	}
	// A pre-minted id (the require-approval path) lets the approval bind to
	// the decision before the row records; empty mints in the store.
	if decisionID != "" {
		d.ID = decisionID
	}
	if v.RuleIDs == nil {
		d.RuleIDs = []string{}
	}
	hash, err := policySetHashBytes(v.PolicySetHash)
	if err != nil {
		return "", err
	}
	d.PolicySetHash = hash
	d.Evidence, err = evidenceJSON(in, res, approvalID, v.WouldRuleIDs)
	if err != nil {
		return "", err
	}
	if err := g.Writer.Append(d); err != nil {
		return "", err
	}
	return d.ID, nil
}

// recordInputsDenied / recordDenied record the fail-closed paths that never
// reached rule evaluation — minimal evidence naming the cause.
func (g *Gate) recordInputsDenied(ev *Evaluation, v *Verdict, cause error) (string, error) {
	return g.recordDenied(ev, v, map[string]any{"inputUnavailable": cause.Error()})
}

func (g *Gate) recordDenied(ev *Evaluation, v *Verdict, extra map[string]any) (string, error) {
	hash, err := policySetHashBytes(v.PolicySetHash)
	if err != nil {
		return "", err
	}
	ev0 := map[string]any{"phase": "pre-evaluation"}
	if len(v.WouldRuleIDs) > 0 {
		ev0["wouldRuleIds"] = v.WouldRuleIDs
	}
	for k, val := range extra {
		ev0[k] = val
	}
	evidence, err := audit.Canonicalize(ev0)
	if err != nil {
		return "", err
	}
	d := &audit.Decision{
		EvalPoint:      ev.EvalPoint,
		Advisory:       ev.Advisory,
		Decision:       v.Decision,
		WouldDecision:  v.WouldDecision,
		RuleIDs:        v.RuleIDs,
		PolicySetHash:  hash,
		Severity:       v.Severity,
		RequestID:      ev.RequestID,
		SubjectKind:    ev.Subject.Kind,
		SubjectNS:      ev.Subject.Namespace,
		SubjectName:    ev.Subject.Name,
		ArtifactDigest: ev.Digest,
		WorkspaceID:    ev.Workspace,
		Reason:         v.Reason,
		Evidence:       evidence,
	}
	if d.RuleIDs == nil {
		d.RuleIDs = []string{}
	}
	if err := g.Writer.Append(d); err != nil {
		return "", err
	}
	return d.ID, nil
}

func policySetHashBytes(hash string) ([]byte, error) {
	raw, ok := strings.CutPrefix(hash, "sha256:")
	if !ok {
		return nil, fmt.Errorf("policy set hash %q missing sha256: prefix", hash)
	}
	b, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("policy set hash: %w", err)
	}
	return b, nil
}

// evidenceJSON renders the §5.5 evidence object (canonical JSON; integers
// only). scanAgeHours is nil when the artifact has no scan.
func evidenceJSON(in *policy.Inputs, res *policy.Result, approvalID string, wouldRuleIDs []string) ([]byte, error) {
	var scanAge any
	if scannedAt, err := time.Parse(time.RFC3339, in.Artifact.Scan.ScannedAt); err == nil && !scannedAt.IsZero() {
		scanAge = int(in.Now.Sub(scannedAt) / time.Hour)
	}
	referralCheck := "pass"
	for _, d := range res.Baseline {
		if d.RuleID == policy.RuleReferralsVerified {
			referralCheck = "fail"
		}
	}
	ev := map[string]any{
		"registryCosignStatus": in.Artifact.CosignStatus,
		"scanAgeHours":         scanAge,
		"publishState":         in.Artifact.PublishState,
		"referralCheck":        referralCheck,
		"inputStaleness": map[string]any{
			"registryMetadataSeconds": in.Artifact.StaleSeconds,
			"quotaSeconds":            in.Quota.StaleSeconds,
		},
	}
	// cosign rides only when a verification ran — digestless requests
	// (remote/stdio MCPArtifacts, pinless-inline definitions) carry no
	// artifact, so there is no status to record.
	if in.VerifyResult.Status != "" {
		ev["cosign"] = map[string]any{"source": "gate-local", "status": in.VerifyResult.Status, "checkedAt": in.VerifyResult.CheckedAt}
	}
	if approvalID != "" {
		ev["approvalId"] = approvalID
	}
	// OQ-studio-10: the sandbox class stamps evaluated rows so an
	// approval-skip is attributable post-hoc; absent otherwise, so
	// non-sandbox evidence is byte-identical to the prior shape.
	if in.Sandbox {
		ev["namespaceClass"] = "sandbox"
	}
	if len(wouldRuleIDs) > 0 {
		ev["wouldRuleIds"] = wouldRuleIDs
	}
	return audit.Canonicalize(ev)
}

// bindApproval creates (or reuses) the approval bound to a require-approval
// verdict (§6.4): change_digest is the canonical-JSON sha256 of the object
// as evaluated (invariant 1's supersede anchor), approvers/expiry come from
// the deciding rule's spec. Voided superseded approvals each get an audit
// row (invariant 5), as does the request itself.
func (g *Gate) bindApproval(ev *Evaluation, res *policy.Result, decisionID string) (string, error) {
	// Nil-Service posture: an unwired workflow must deny
	// fail-closed on the binding path, never panic — the caller converts
	// this to a denyEvalError like any other binding failure.
	if g.Approvals == nil {
		return "", errors.New("approval workflow not configured")
	}
	spec := res.Approval
	expiry, err := spec.ExpiryDuration()
	if err != nil {
		return "", err
	}
	changeDigest, err := audit.ObjectSpecDigest(ev.Object)
	if err != nil {
		return "", err
	}
	refApprovers := make([]approval.ApproverRef, 0, len(spec.Approvers))
	for _, ap := range spec.Approvers {
		refApprovers = append(refApprovers, approval.ApproverRef{Type: ap.Type, ID: ap.ID})
	}
	a, voided, err := g.Approvals.Observe(approval.RequireRequest{
		DecisionID:        decisionID,
		ChangeDigest:      changeDigest,
		Object:            ev.Object,
		SubjectKind:       ev.Kind,
		SubjectNS:         ev.Subject.Namespace,
		SubjectName:       ev.Subject.Name,
		Workspace:         ev.Workspace,
		RequestedBy:       ev.Username,
		Approvers:         refApprovers,
		RuleIDs:           res.RuleIDs,
		ApprovalsRequired: spec.ApprovalsRequired,
		Expiry:            expiry,
	})
	if err != nil {
		return "", err
	}
	for _, v := range voided {
		if err := g.recordApprovalEvent(v, "", audit.DecisionDeny, audit.ReasonApprovalVoid,
			map[string]any{"supersededBy": a.ID}); err != nil {
			return "", err
		}
	}
	stamp := g.Conditions != nil && !ev.deleting()
	if approval.Satisfied(a) {
		// Same-generation reuse: these exact spec bytes were already
		// approved. Re-stamp the satisfied flip (the writer re-verifies the
		// live spec against the bind digest) and record the reuse — no new
		// approval window and no approval.requested event.
		if err := g.recordApprovalEvent(a, "", audit.DecisionRequireApproval, audit.ReasonApproved,
			map[string]any{"boundDecisionId": decisionID, "changeDigest": changeDigest}); err != nil {
			return "", err
		}
		if stamp {
			g.Conditions.SatisfiedAsync(ev.Kind, ev.Subject.Namespace, ev.Subject.Name, changeDigest, a.ID, res.RuleIDs)
		}
		return a.ID, nil
	}
	if a.Status != approval.StatusPending {
		// A denied or expired generation stays decided: the write is still
		// admitted (park posture) but the condition keeps the operator from
		// rendering. The remedy is a new generation, never a fresh window
		// over the same bytes.
		switch a.Status {
		case approval.StatusDenied:
			if stamp {
				g.Conditions.DeniedAsync(ev.Kind, ev.Subject.Namespace, ev.Subject.Name, a.ID, res.RuleIDs)
			}
		case approval.StatusExpired:
			if stamp {
				g.Conditions.ExpiredAsync(ev.Kind, ev.Subject.Namespace, ev.Subject.Name, a.ID, res.RuleIDs)
			}
		default:
			// Any other status (void, or a future state) carries no
			// decision to bind: fail closed rather than ALLOW without a
			// condition.
			return "", fmt.Errorf("approval %s has status %s; no decision to bind", a.ID, a.Status)
		}
		return a.ID, nil
	}
	if err := g.recordApprovalEvent(a, "", audit.DecisionRequireApproval, audit.ReasonApprovalPending,
		map[string]any{"boundDecisionId": decisionID, "changeDigest": changeDigest}); err != nil {
		return "", err
	}
	// Park posture: the ALLOW response carries no condition — the
	// ApprovalPending stamp fires post-response (the goroutine races the
	// apiserver's persist; the writer's CREATE-race retries absorb it).
	if stamp {
		g.Conditions.ParkAsync(ev.Kind, ev.Subject.Namespace, ev.Subject.Name, a.ID, res.RuleIDs)
	}
	return a.ID, nil
}

// recordApprovalEvent appends one §5.6 transition row to the Gate chain
// (invariant 5): eval_point=approval, the transition carried in
// decision/reason, evidence naming the approval.
func (g *Gate) recordApprovalEvent(a approval.Approval, principal, decision, reason string, extra map[string]any) error {
	hash, err := policySetHashBytes(g.Engine.PolicySetHash())
	if err != nil {
		return err
	}
	ev := map[string]any{"approvalId": a.ID, "transition": reason}
	for k, v := range extra {
		ev[k] = v
	}
	evidence, err := audit.Canonicalize(ev)
	if err != nil {
		return err
	}
	d := &audit.Decision{
		EvalPoint:   audit.EvalApproval,
		Decision:    decision,
		RuleIDs:     []string{},
		Severity:    "medium",
		RequestID:   audit.NewUUIDv7(),
		SubjectKind: a.SubjectKind,
		SubjectNS:   a.SubjectNS,
		SubjectName: a.SubjectName,
		WorkspaceID: a.Workspace,
		PrincipalID: principal,
		Evidence:    evidence,
		Reason:      reason,
	}
	d.PolicySetHash = hash
	return g.Writer.Append(d)
}

// recordApprovalDecision writes the §5.6 decided row (invariant 5) for a
// successful Decide: approve → allow, deny → deny, evidence naming the
// principal.
func (g *Gate) recordApprovalDecision(a approval.Approval, principal string) error {
	decision := audit.DecisionDeny
	if a.Status == approval.StatusApproved {
		decision = audit.DecisionAllow
	}
	return g.recordApprovalEvent(a, principal, decision, audit.ReasonApprovalDecided, nil)
}

// SweepApprovals expires every pending approval past its deadline (§5.6
// invariant 3: timeout is a deny, never a silent pass) and writes an audit
// row per swept approval. The sweep is the ticker's
// job (main); an audit-write failure here is logged, not fatal — the
// transition already happened, and the next chain verify would surface the
// gap. Returns the swept ids.
func (g *Gate) SweepApprovals() []string {
	if g.Approvals == nil {
		return nil
	}
	swept := g.Approvals.Expire()
	for _, id := range swept {
		a, ok, err := g.Approvals.Store.Get(id)
		if err != nil {
			slog.Warn("approval sweep read failed", "approvalId", id, "err", err)
			continue
		}
		if !ok {
			continue
		}
		if err := g.recordApprovalEvent(a, "", audit.DecisionDeny, audit.ReasonApprovalExpired, nil); err != nil {
			slog.Warn("approval expiry audit row failed", "approvalId", id, "err", err)
		}
		// The sweep re-stamps only CRs it holds expired-approval records
		// for (bounds staleness: an unrecorded expiry never touches a CR).
		if g.Conditions != nil {
			g.Conditions.ExpiredAsync(a.SubjectKind, a.SubjectNS, a.SubjectName, a.ID, a.RuleIDs)
		}
	}
	return swept
}
