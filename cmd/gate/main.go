// Command gate is the Weftplane Gate entry point (docs/design-gate.md §7.2).
//
// Ports: 9443 = admission webhook + advisory eval API + decision/audit
// reads + the GateService ConnectRPC (TLS; optional client mTLS) + GET
// /healthz liveness; 8081 = ops (/healthz, /readyz). PORT overrides the
// ops port for local development; ADMIT_PORT overrides 9443.
//
// TLS: WEFTPLANE_GATE_TLS_CERT and WEFTPLANE_GATE_TLS_KEY — set both for
// TLS, neither for local plaintext, or the process refuses to start.
// WEFTPLANE_GATE_CLIENT_CA (requires TLS) verifies client certificates
// when presented. GATE_POLICIES_FILE loads policy packs (JSON); absent,
// the baseline invariants plus default-deny still enforce (§5.2.6).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/weftplane/weftplane-gate/internal/admission"
	"github.com/weftplane/weftplane-gate/internal/approval"
	"github.com/weftplane/weftplane-gate/internal/approval/pgstore"
	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/audit/pgaudit"
	"github.com/weftplane/weftplane-gate/internal/gate"
	"github.com/weftplane/weftplane-gate/internal/kubecond"
	"github.com/weftplane/weftplane-gate/internal/policy"
	"github.com/weftplane/weftplane-gate/internal/runtimepolicy"
)

const (
	defaultOpsPort   = "8081"
	defaultAdmitPort = "9443"
)

type packFile struct {
	Packs []policy.Pack `json:"packs"`
}

type packJSON struct {
	Name  string        `json:"name"`
	Mode  string        `json:"mode"`
	Rules []policy.Rule `json:"rules"`
}

// loadPacks reads the pack file; it unmarshals through packJSON because the
// Mode is a plain string there.
func loadPacks(path string) ([]policy.Pack, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file packFile
	if err := json.Unmarshal(raw, &file); err == nil && len(file.Packs) > 0 {
		return file.Packs, nil
	}
	var packs []packJSON
	if err := json.Unmarshal(raw, &packs); err != nil {
		return nil, fmt.Errorf("policy packs: %w", err)
	}
	out := make([]policy.Pack, 0, len(packs))
	for _, p := range packs {
		out = append(out, policy.Pack{Name: p.Name, Rules: p.Rules, Mode: policy.Mode(p.Mode)})
	}
	return out, nil
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("gate failed", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	opsAddr := ":" + envOr("PORT", defaultOpsPort)
	admitAddr := ":" + envOr("ADMIT_PORT", defaultAdmitPort)

	var packs []policy.Pack
	if path := os.Getenv("GATE_POLICIES_FILE"); path != "" {
		loaded, err := loadPacks(path)
		if err != nil {
			return err
		}
		packs = loaded
		log.Info("policy packs loaded", "file", path, "packs", len(packs))
	}
	engine, err := policy.NewEngine(packs)
	if err != nil {
		return err
	}

	memChain := audit.NewStore()
	// D-14: ABSENT GATE_POSTGRES_URL keeps both stores in memory; a
	// configured-but-broken backend fails startup — never a silent
	// fallback into memory with durable expectations.
	var approvals approval.Storer = approval.NewStore()
	var cursor audit.Cursor = audit.NewMemoryCursor(memChain)
	var writer admission.DecisionWriter = memChain
	if u := os.Getenv("GATE_POSTGRES_URL"); u != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		ps, err := pgstore.New(ctx, u)
		if err != nil {
			cancel()
			return err
		}
		defer ps.Close()
		approvals = ps
		pa, err := pgaudit.New(ctx, u)
		cancel()
		if err != nil {
			return err
		}
		defer pa.Close()
		writer, cursor = pa, pa
		log.Info("decision + approval stores durable", "backend", "postgres")
	} else {
		log.Info("decision + approval stores in-memory", "reason", "GATE_POSTGRES_URL unset")
	}
	// Records (§5.7): the real direct-C2 pull when GATE_REGISTRY_URL is
	// set; without it the record input is unavailable and every admission
	// denies fail-closed — the stub no longer
	// serves the admission path.
	var records admission.RecordSource = admission.UnavailableRecords{}
	if u := os.Getenv("GATE_REGISTRY_URL"); u != "" {
		rr, err := admission.NewRegistryRecords(u)
		if err != nil {
			return err
		}
		records = rr
		log.Info("registry records source live", "url", u)
	} else {
		log.Warn("GATE_REGISTRY_URL unset; record input unavailable — admissions deny fail-closed")
	}
	// Identity + quota (§3.3): Core internal-API clients when
	// GATE_CORE_URL is set; without it both inputs are unavailable and
	// every admission denies fail-closed — the
	// stubs no longer serve the admission path.
	var identity admission.IdentitySource = admission.UnavailableIdentity{}
	var quotas admission.QuotaSource = admission.UnavailableQuota{}
	// eventForwarder/eventForwardEvery are set with the Core clients and
	// started once the run context exists.
	var eventForwarder *audit.Forwarder
	var eventForwardEvery time.Duration
	if u := os.Getenv("GATE_CORE_URL"); u != "" {
		hc, err := admission.CoreTransport()
		if err != nil {
			return err
		}
		cid, err := admission.NewCoreIdentity(u, hc)
		if err != nil {
			return err
		}
		cq, err := admission.NewCoreQuotas(u, hc)
		if err != nil {
			return err
		}
		identity, quotas = cid, cq
		log.Info("core internal API clients live", "url", u)
		// §5.6 invariant 5 / §6.7: approval transitions export as
		// io.weftplane.approval.* CloudEvents (at-least-once) — a
		// tail-forwarder over the invariant-5 rows, so a downed sink
		// stalls the cursor and never skips; the S4 leg exercises Core's
		// ingest. Event export is async by contract: delivery failures
		// never fail an admission or decide (the row is the fail-closed
		// record; the event is the fan-out).
		forwardEvery, perr := time.ParseDuration(envOr("GATE_EVENT_FORWARD_INTERVAL", (2 * time.Second).String()))
		if perr != nil {
			return fmt.Errorf("GATE_EVENT_FORWARD_INTERVAL is not a duration: %w", perr)
		}
		fwd := &audit.Forwarder{
			Cursor: cursor,
			Sink:   &audit.HTTPSink{URL: strings.TrimRight(u, "/") + audit.CoreEventsPath, Client: hc},
			Source: audit.EventSource,
			Log:    func(msg, rowID string, err error) { log.Warn(msg, "rowId", rowID, "err", err) },
		}
		eventForwarder, eventForwardEvery = fwd, forwardEvery
		log.Info("approval event forwarder configured", "sink", u+audit.CoreEventsPath, "interval", forwardEvery)
	} else {
		log.Warn("GATE_CORE_URL unset; identity/quota inputs unavailable — admissions deny fail-closed")
	}
	// §6.4 condition writer: stamps PolicyCompliant on the
	// operator CRs post-admission. Writer-off + require-approval =
	// park-forever — fail-closed by design (the approval record is the
	// truth), but loud: core's resume path waits on a condition nobody
	// writes. A misconfigured ON fails startup.
	var conditions *kubecond.Writer
	switch v := os.Getenv("GATE_CONDITION_WRITER"); v {
	case "", "off", "false", "0":
		log.Warn("condition writer off; require-approval verdicts park forever (fail-closed) — set GATE_CONDITION_WRITER=on in-cluster")
	case "on", "true", "1":
		cw, err := kubecond.InCluster()
		if err != nil {
			return fmt.Errorf("GATE_CONDITION_WRITER=on requires in-cluster credentials: %w", err)
		}
		conditions = cw
		log.Info("condition writer live (in-cluster)", "group", kubecond.APIGroup)
	default:
		return fmt.Errorf("GATE_CONDITION_WRITER %q is not on/off", v)
	}
	// OQ-studio-10 namespace-class source: in-cluster reads of the live
	// Namespace object for the weftplane.io/sandbox label. Off ⇒ the
	// class is unresolved everywhere and approval requirements stay
	// enforced (fail-closed); a configured-but-unreachable API surfaces
	// per-admission warnings, never a skip.
	var namespaces admission.NamespaceSource
	switch v := os.Getenv("GATE_NAMESPACE_CLASS"); v {
	case "", "off", "false", "0":
		log.Info("namespace class source off; sandbox contexts unresolved — approvals enforced everywhere")
	case "on", "true", "1":
		ns, err := admission.InClusterNamespaces()
		if err != nil {
			return fmt.Errorf("GATE_NAMESPACE_CLASS=on requires in-cluster credentials: %w", err)
		}
		namespaces = ns
		log.Info("namespace class source live (in-cluster)", "label", admission.SandboxNamespaceLabel)
	default:
		return fmt.Errorf("GATE_NAMESPACE_CLASS %q is not on/off", v)
	}
	g := &admission.Gate{
		Engine:     engine,
		Identity:   identity,
		Records:    records,
		Quotas:     quotas,
		Writer:     writer,
		Namespaces: namespaces,
		GateSA:     envOr("GATE_SERVICE_ACCOUNT", "system:serviceaccount:weftplane-system:weftplane-gate"),
		Now:        time.Now,
		// C6 (§5.6): decide-time identity re-verification (invariant 4) —
		// mapped, non-service-account principals carrying the approver or
		// admin role. User-ref eligibility is exact-match; group refs
		// refuse until Core IAM serves group expansion (fail-closed, never
		// a grant on missing data).
		Approvals: &approval.Service{
			Store:       approvals,
			Identity:    approvalIdentity(identity),
			Eligibility: approvalEligibility(),
		},
		Conditions: conditions,
	}
	// Verification needs a roots bundle; without one, Gate-local
	// verification reports error => dependent rules deny unevaluated
	// (fail-closed). Real roots arrive via the chart secret volume.
	roots, rootErr := loadRoots()
	if rootErr != nil {
		log.Warn("verification roots unavailable; signature rules will deny unevaluated", "err", rootErr)
	} else {
		v, err := verifyFor(roots)
		if err != nil {
			return err
		}
		g.Verifier = v
	}
	if g.Verifier == nil {
		g.Verifier = failingVerifier{}
	}

	// §5.9 distribution: the compiled-document map is the serving source.
	// Boot recompiles every latest-allow under the ACTIVE policy set from
	// the decision chain — the chain is the source of truth, the map the
	// projection (no replica-to-replica sync; every replica hydrates from
	// the same rows). A runtime activation path, when one exists, re-invokes
	// rehydrate: invalidation is total (Reset) before the recompile, never
	// a window with no source. GATE_POLICIES_FILE loads once today, so this
	// is the only call site.
	docs := runtimepolicy.NewMap()
	g.PolicyDocs = docs
	rehydrate := func() (int, error) {
		reader, ok := writer.(audit.AllowReader)
		if !ok {
			return 0, fmt.Errorf("decision writer does not expose AllowReader")
		}
		raw, err := hex.DecodeString(strings.TrimPrefix(engine.PolicySetHash(), "sha256:"))
		if err != nil {
			return 0, fmt.Errorf("active policy set hash: %w", err)
		}
		rows, err := reader.LatestAllows(raw)
		if err != nil {
			return 0, err
		}
		in := make([]runtimepolicy.AllowRow, 0, len(rows))
		for _, r := range rows {
			// v1 scope is AgentRelease only (ruling c): other kinds' allow
			// rows carry pins but compile nothing.
			if r.SubjectKind != "AgentRelease" {
				continue
			}
			in = append(in, runtimepolicy.AllowRow{
				SubjectKind: r.SubjectKind, SubjectNS: r.SubjectNS, SubjectName: r.SubjectName,
				ArtifactDigest: r.ArtifactDigest, DecisionID: r.ID, PolicySetHash: r.PolicySetHash,
				WorkspaceID: r.WorkspaceID,
			})
		}
		docs.Reset()
		return runtimepolicy.Hydrate(docs, in)
	}
	if n, err := rehydrate(); err != nil {
		return fmt.Errorf("runtimepolicy boot recompile: %w", err)
	} else if n > 0 {
		log.Info("runtimepolicy recompiled from decision chain", "documents", n, "policySet", engine.PolicySetHash())
	}

	cert, key := os.Getenv("WEFTPLANE_GATE_TLS_CERT"), os.Getenv("WEFTPLANE_GATE_TLS_KEY")
	haveTLS, err := resolveTLSMode(cert, key)
	if err != nil {
		return err
	}
	if !haveTLS {
		log.Warn("9443 serving plaintext: set WEFTPLANE_GATE_TLS_CERT/KEY for TLS", "addr", admitAddr)
	}
	// Client mTLS (§7.2, 3b MEDIUM-1): with a configured CA the wrapper
	// serves cert-less callers ONLY the kube-apiserver webhook — eval,
	// ConnectRPC, and audit reads demand a verified peer (401 otherwise).
	// Caller identity on eval still comes from the forwarded
	// actor; the verified peer binds it once all callers present certs.
	caPath := os.Getenv("WEFTPLANE_GATE_CLIENT_CA")
	var clientCAs *x509.CertPool
	var rp *runtimepolicy.Server
	if caPath != "" {
		if !haveTLS {
			return errors.New("WEFTPLANE_GATE_CLIENT_CA requires WEFTPLANE_GATE_TLS_CERT/KEY")
		}
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return err
		}
		clientCAs = x509.NewCertPool()
		if !clientCAs.AppendCertsFromPEM(caPEM) {
			return fmt.Errorf("client CA bundle %s carries no PEM certificates", caPath)
		}
		// RuntimePolicy distribution (§5.9): GATE_POLICY_CLIENTS
		// principals match the extracted peer identity byte-exactly (no
		// trimming, no case-folding; default sa/gateway). Mounted only with
		// a client CA — without mTLS there is no peer identity to allowlist.
		allow := strings.Split(envOr("GATE_POLICY_CLIENTS", "sa/gateway"), ",")
		// RC-10 ruling (option (a), cluster-state-derived): run-lease
		// policy keys resolve through the run's SandboxRun CR and serve
		// the sandbox partition. Off (not in-cluster), run-generation
		// keys deny fail-closed — the map alone never matches them.
		var policySrc runtimepolicy.Source = docs
		if runs, rerr := runtimepolicy.InClusterSandboxRuns(); rerr == nil {
			policySrc = runtimepolicy.NewRunLeaseDocs(docs, runs, log)
			log.Info("runtimepolicy run-lease resolution live (in-cluster)", "namespace", runtimepolicy.SandboxSystemNamespace)
		} else {
			log.Warn("runtimepolicy run-lease resolution unavailable; run-generation keys deny policy-unavailable", "err", rerr)
		}
		rp = runtimepolicy.NewServer(policySrc, allow, log)
		log.Info("runtimepolicy distribution mounted", "allowlist", strings.Join(allow, ","))
	}
	var handler http.Handler = admission.Handler(g, rp)
	// G-3: the identity-bearing 9443 surfaces (eval, audit reads,
	// approvals, the ConnectRPC) demand a verified peer — ALWAYS. With a
	// client CA the wrapper enforces mTLS (except the cert-less webhook);
	// without one no chain can verify, so the same wrapper refuses those
	// surfaces outright instead of serving an unauthenticated control
	// plane (cc989f6-class fail-closed). /healthz rides outside the
	// wrapper (liveness-only).
	handler = admission.RequireVerifiedPeer(handler)
	if clientCAs != nil {
		log.Info("9443 requires verified peers except the webhook", "ca", caPath)
	} else {
		log.Warn("no client CA configured: 9443 serves ONLY the cert-less webhook (+ /healthz); eval, audit reads, and approvals refuse — set WEFTPLANE_GATE_CLIENT_CA to serve them")
	}
	// Liveness /healthz on the admission surface, outside the
	// verified-peer wrapper: Core's §7.9 policy-watch probe GETs
	// CORE_GATE_URL + /healthz here (the dual-consumer seam) and the
	// kube liveness probe carries no client cert. Liveness only —
	// input outages deny with a cause rather than failing health.
	handler = admission.WithHealthz(handler)
	opsSrv := &http.Server{
		Addr:              opsAddr,
		Handler:           gate.NewHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	admitSrv := &http.Server{
		Addr:              admitAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if clientCAs != nil {
		admitSrv.TLSConfig = &tls.Config{
			ClientCAs:  clientCAs,
			ClientAuth: tls.VerifyClientCertIfGiven,
			MinVersion: tls.VersionTLS12,
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 2)
	go func() {
		errCh <- opsSrv.ListenAndServe()
	}()
	go func() {
		if haveTLS {
			errCh <- admitSrv.ListenAndServeTLS(cert, key)
			return
		}
		errCh <- admitSrv.ListenAndServe()
	}()
	// Approval expiry sweeper (§5.6 invariant 3): expiry is a deny, never
	// a silent pass — Decide refuses past-deadline approvals anyway; the
	// sweeper flips state and writes the audit rows between decides.
	sweepEvery := envOr("GATE_APPROVAL_SWEEP_INTERVAL", time.Minute.String())
	sweepInterval, err := time.ParseDuration(sweepEvery)
	if err != nil {
		return fmt.Errorf("GATE_APPROVAL_SWEEP_INTERVAL %q is not a duration: %w", sweepEvery, err)
	}
	go func() {
		ticker := time.NewTicker(sweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				g.SweepApprovals()
			}
		}
	}()
	if eventForwarder != nil {
		go eventForwarder.Run(ctx, eventForwardEvery)
	}
	log.Info("weftplane-gate listening", "ops", opsAddr, "admission", admitAddr, "tls", haveTLS)

	var once sync.Once
	shutdown := func() {
		once.Do(func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = opsSrv.Shutdown(shutdownCtx)
			_ = admitSrv.Shutdown(shutdownCtx)
		})
	}

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
	}
	shutdown()
	return nil
}

// resolveTLSMode implements the set-together rule: TLS requires both
// env paths; exactly one is a hard error; neither is plaintext.
func resolveTLSMode(cert, key string) (bool, error) {
	if (cert != "") != (key != "") {
		return false, errors.New("WEFTPLANE_GATE_TLS_CERT and WEFTPLANE_GATE_TLS_KEY must be set together")
	}
	return cert != "", nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// approvalIdentity re-verifies the deciding principal at decide time
// (§5.6 invariant 4): mapped, not a service account, and
// carrying the approver or admin role. The request-time assertion is never
// trusted — this check runs on every Decide.
func approvalIdentity(src admission.IdentitySource) approval.IdentityCheck {
	return func(principal string) (bool, []string, error) {
		if strings.HasPrefix(principal, "system:serviceaccount:") || strings.HasPrefix(principal, "system:") {
			return false, nil, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		id, err := src.Resolve(ctx, principal)
		if err != nil {
			return false, nil, err
		}
		if !id.Mapped {
			return false, nil, nil
		}
		for _, r := range id.Roles {
			if r == "approver" || r == "admin" {
				return true, id.Roles, nil
			}
		}
		return false, nil, nil
	}
}

// approvalEligibility checks the required-approver set (§5.6 group
// semantics): user refs match exactly; group refs require Core IAM group
// expansion, which v0.x Core does not serve (effective role only) — they
// error fail-closed rather than grant.
func approvalEligibility() approval.EligibilityCheck {
	return func(principal string, required []approval.ApproverRef) (bool, []string, error) {
		for _, r := range required {
			switch r.Type {
			case "user":
				if r.ID == principal {
					return true, nil, nil
				}
			case "group":
				return false, nil, fmt.Errorf("approval: group %q needs Core IAM group expansion (not served in v0.x)", r.ID)
			}
		}
		return false, nil, nil
	}
}
