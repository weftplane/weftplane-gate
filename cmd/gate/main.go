// Command gate is the Weftplane Gate entry point (docs/design-gate.md §7.2).
//
// Ports: 9443 = advisory eval API + decision/audit reads + the GateService
// ConnectRPC (TLS; optional client mTLS) + GET /healthz liveness, plus the
// legacy cert-less POST /admission path when the dedicated webhook listener
// is inactive; 8081 = ops (/healthz, /readyz); 9444 = dedicated
// admission-webhook HTTPS listener (started only when
// WEFTPLANE_GATE_WEBHOOK_TLS_CERT/KEY are set; WEFTPLANE_GATE_WEBHOOK_ADDR
// overrides the address). When the dedicated listener is active, cert-less
// POST /admission on 9443 is refused (401); verified mTLS peers keep the
// 9443 path. Admission bodies are capped at 4 MiB on both listeners.
// PORT overrides the ops port for local development; ADMIT_PORT overrides
// 9443.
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
	"math"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/weftplane/weftplane-gate/internal/admission"
	"github.com/weftplane/weftplane-gate/internal/anchor"
	"github.com/weftplane/weftplane-gate/internal/approval"
	"github.com/weftplane/weftplane-gate/internal/approval/pgstore"
	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/audit/pgaudit"
	"github.com/weftplane/weftplane-gate/internal/gate"
	"github.com/weftplane/weftplane-gate/internal/kubecond"
	"github.com/weftplane/weftplane-gate/internal/leaderelection"
	"github.com/weftplane/weftplane-gate/internal/metrics"
	"github.com/weftplane/weftplane-gate/internal/policy"
	"github.com/weftplane/weftplane-gate/internal/runtimepolicy"
)

const (
	defaultOpsPort     = "8081"
	defaultAdmitPort   = "9443"
	defaultWebhookAddr = ":9444"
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
	webhookAddr := envOr("WEFTPLANE_GATE_WEBHOOK_ADDR", defaultWebhookAddr)

	m := metrics.NewGate()
	enforced, err := envBool("GATE_ENFORCED", true)
	if err != nil {
		return err
	}
	m.SetEnforced(enforced)
	if !enforced {
		log.Error("SECURITY WARNING: gate.enforced=false — admission is advisory-only (all binding admissions allow); standalone installs only")
	}
	leaderElection, err := envBool("GATE_LEADER_ELECTION", false)
	if err != nil {
		return err
	}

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
	m.SetPolicyActiveSetHash(engine.PolicySetHash())

	memChain := audit.NewStore()
	// D-14: ABSENT GATE_POSTGRES_URL keeps both stores in memory; a
	// configured-but-broken backend fails startup — never a silent
	// fallback into memory with durable expectations.
	var approvals approval.Storer = approval.NewStore()
	var cursor audit.Cursor = audit.NewMemoryCursor(memChain)
	var writer admission.DecisionWriter = memChain
	var ledger audit.ChainLedger = memChain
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
		ledger = pa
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
	var coreEventsSink audit.Sink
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
		coreEventsSink = &audit.HTTPSink{URL: strings.TrimRight(u, "/") + audit.CoreEventsPath, Client: hc}
		fwd := &audit.Forwarder{
			Cursor: cursor,
			Sink:   coreEventsSink,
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
	// §4.2 nightly anchor + hourly/weekly verifier. No sink configured
	// disables anchoring (and its freshness enforcement) loudly; the
	// chart's default file sink enables both in-cluster.
	var anchorRunner *anchor.Runner
	anchorSinkURL := os.Getenv("GATE_ANCHOR_SINK_URL")
	anchorSinkFile := os.Getenv("GATE_ANCHOR_SINK_FILE")
	if anchorSinkURL != "" || anchorSinkFile != "" {
		var sink anchor.Sink
		if anchorSinkURL != "" {
			sink = &anchor.HTTPSink{URL: anchorSinkURL, Token: os.Getenv("GATE_ANCHOR_SINK_TOKEN")}
		} else {
			sink = &anchor.FileSink{Path: anchorSinkFile}
		}
		interval, err := envDuration("GATE_ANCHOR_INTERVAL", anchor.DefaultInterval.String())
		if err != nil {
			return err
		}
		retry, err := envDuration("GATE_ANCHOR_RETRY_INTERVAL", anchor.DefaultRetryInterval.String())
		if err != nil {
			return err
		}
		grace, err := envDuration("GATE_ANCHOR_GRACE", anchor.DefaultGrace.String())
		if err != nil {
			return err
		}
		tailEvery, err := envDuration("GATE_ANCHOR_TAIL_INTERVAL", anchor.DefaultTailEvery.String())
		if err != nil {
			return err
		}
		fullEvery, err := envDuration("GATE_ANCHOR_FULL_INTERVAL", anchor.DefaultFullEvery.String())
		if err != nil {
			return err
		}
		tailSize, err := envInt("GATE_ANCHOR_TAIL_SIZE", anchor.DefaultTailSize)
		if err != nil {
			return err
		}
		anchorRunner = &anchor.Runner{
			Store:     ledger,
			Sink:      sink,
			Events:    coreEventsSink,
			Source:    audit.EventSource,
			Interval:  interval,
			Retry:     retry,
			Grace:     grace,
			TailEvery: tailEvery,
			TailSize:  tailSize,
			FullEvery: fullEvery,
			Log:       func(msg string, err error) { log.Warn(msg, "err", err) },
			OnVerificationFailure: func(kind string, err error) {
				m.IncVerificationFailure()
				log.Error("audit verification failed", "kind", kind, "err", err)
			},
		}
		log.Info("audit anchoring enabled", "interval", interval, "grace", grace, "tailEvery", tailEvery, "fullEvery", fullEvery)
	} else {
		log.Warn("no audit anchor sink configured; nightly anchoring, freshness enforcement, and chain verifier are disabled")
	}
	var anchorFreshness func() error
	if anchorRunner != nil {
		anchorFreshness = anchorRunner.CheckFreshness
	}

	m.Registry().GaugeFunc("gate_approval_pending_count", "Pending approval requests.", func() float64 {
		list, err := approvals.List()
		if err != nil {
			return math.NaN()
		}
		n := 0
		for _, a := range list {
			if a.Status == approval.StatusPending {
				n++
			}
		}
		return float64(n)
	})
	m.Registry().GaugeFunc("gate_audit_chain_head_age", "Seconds since the newest audit anchor (or oldest retained decision before any anchor).", func() float64 {
		if anchorRunner != nil {
			return anchorRunner.HeadAgeSeconds()
		}
		a, err := ledger.LatestAnchor()
		if err == nil {
			age := time.Since(a.AnchoredAt).Seconds()
			if age < 0 {
				return 0
			}
			return age
		}
		if !errors.Is(err, audit.ErrNoAnchor) {
			return math.NaN()
		}
		t, ok, err := ledger.FirstDecisionTime()
		if err != nil {
			return math.NaN()
		}
		if ok {
			age := time.Since(t).Seconds()
			if age < 0 {
				return 0
			}
			return age
		}
		return 0
	})
	m.Registry().GaugeFunc("gate_condition_write_lag_seconds", "Latency in seconds of the most recently landed condition stamp write (GET plus status PUT and bounded retries). This is stamp-write latency, not end-to-end decision-to-condition lag.", func() float64 {
		if conditions != nil {
			return conditions.LastLagSeconds()
		}
		return 0
	})

	g := &admission.Gate{
		Engine:             engine,
		Identity:           identity,
		Records:            records,
		Quotas:             quotas,
		Writer:             writer,
		Namespaces:         namespaces,
		GateSA:             envOr("GATE_SERVICE_ACCOUNT", "system:serviceaccount:weftplane-system:weftplane-gate"),
		Now:                time.Now,
		Metrics:            m,
		DisableEnforcement: !enforced,
		AnchorFreshness:    anchorFreshness,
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
	webhookCert, webhookKey := os.Getenv("WEFTPLANE_GATE_WEBHOOK_TLS_CERT"), os.Getenv("WEFTPLANE_GATE_WEBHOOK_TLS_KEY")
	haveWebhookTLS, err := resolveCertPair(webhookCert, webhookKey, "WEFTPLANE_GATE_WEBHOOK_TLS_CERT", "WEFTPLANE_GATE_WEBHOOK_TLS_KEY")
	if err != nil {
		return err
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
	// client CA the wrapper enforces mTLS; without one no chain can verify,
	// so the same wrapper refuses those surfaces outright instead of serving
	// an unauthenticated control plane (cc989f6-class fail-closed). The
	// cert-less /admission exemption on 9443 applies only while the
	// dedicated webhook listener is inactive: with WEFTPLANE_GATE_WEBHOOK_TLS_CERT/KEY
	// set the apiserver reaches /admission on 9444 and 9443 refuses
	// cert-less /admission (verified peers keep the defense-in-depth path).
	// /healthz rides outside the wrapper (liveness-only).
	handler = admission.RequireVerifiedPeer(handler, admission.WithDedicatedWebhook(haveWebhookTLS))
	if clientCAs != nil {
		if haveWebhookTLS {
			log.Info("9443 requires verified peers for every route; cert-less /admission is refused (webhook served on the dedicated TLS listener)", "ca", caPath, "webhook", webhookAddr)
		} else {
			log.Info("9443 requires verified peers except the webhook", "ca", caPath)
		}
	} else if haveWebhookTLS {
		log.Warn("no client CA configured: 9443 refuses cert-less /admission (dedicated webhook listener is active) and serves ONLY /healthz; eval, audit reads, and approvals refuse — set WEFTPLANE_GATE_CLIENT_CA to serve them", "webhook", webhookAddr)
	} else {
		log.Warn("no client CA configured: 9443 serves ONLY the cert-less webhook (+ /healthz); eval, audit reads, and approvals refuse — set WEFTPLANE_GATE_CLIENT_CA to serve them")
	}
	// Liveness /healthz on the admission surface, outside the
	// verified-peer wrapper: Core's §7.9 policy-watch probe GETs
	// CORE_GATE_URL + /healthz here (the dual-consumer seam) and the
	// kube liveness probe carries no client cert. Liveness only —
	// input outages deny with a cause rather than failing health.
	handler = admission.WithHealthz(handler)
	var (
		leaderMu      sync.Mutex
		leaderErr     error
		leaderHealthy *metrics.Gauge
		leaderErrors  *metrics.Counter
	)
	setLeaderReadyErr := func(err error) {
		leaderMu.Lock()
		leaderErr = err
		leaderMu.Unlock()
	}
	recordLeaderErr := func(err error) {
		if err != nil {
			if leaderHealthy != nil {
				leaderHealthy.Set(0)
			}
			if leaderErrors != nil {
				leaderErrors.Inc()
			}
		} else if leaderHealthy != nil {
			leaderHealthy.Set(1)
		}
	}
	if leaderElection {
		leaderErr = errors.New("leader election has not completed a lease round yet")
		leaderHealthy = m.Registry().Gauge("gate_leader_election_healthy", "1 when the latest leader-election lease round succeeded, 0 on failure.", nil)
		leaderHealthy.Set(0)
		leaderErrors = m.Registry().Counter("gate_leader_election_errors_total", "Total failed leader-election lease rounds.", nil)
	}
	readyChecks := []gate.Check{
		{
			Name: "datastore",
			Check: func(ctx context.Context) error {
				if p, ok := ledger.(interface{ Ping(context.Context) error }); ok {
					return p.Ping(ctx)
				}
				return nil
			},
		},
		{
			Name: "policy-set",
			Check: func(context.Context) error {
				if engine == nil || engine.PolicySetHash() == "" {
					return errors.New("compiled policy set not loaded")
				}
				return nil
			},
		},
		{
			Name: "audit-chain",
			Check: func(ctx context.Context) error {
				if _, _, err := ledger.Head(); err != nil {
					return fmt.Errorf("chain head read: %w", err)
				}
				if w, ok := ledger.(interface{ ChainWritable(context.Context) error }); ok {
					return w.ChainWritable(ctx)
				}
				return nil
			},
		},
	}
	if leaderElection {
		readyChecks = append(readyChecks, gate.Check{
			Name: "leader-election",
			Check: func(context.Context) error {
				leaderMu.Lock()
				defer leaderMu.Unlock()
				if leaderErr != nil {
					return fmt.Errorf("leader election: %w", leaderErr)
				}
				return nil
			},
		})
	}
	var webhookSrv *http.Server
	if haveWebhookTLS {
		webhookSrv = &http.Server{
			Addr:              webhookAddr,
			Handler:           admission.WebhookHandler(g),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
	}
	opsSrv := &http.Server{
		Addr: opsAddr,
		Handler: gate.NewHandler(
			gate.WithMetrics(m.Registry().Handler()),
			gate.WithReadiness(readyChecks...),
		),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	admitSrv := &http.Server{
		Addr:              admitAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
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

	errCh := make(chan error, 3)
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
	if webhookSrv != nil {
		go func() {
			errCh <- webhookSrv.ListenAndServeTLS(webhookCert, webhookKey)
		}()
	}
	// Approval expiry sweeper (§5.6 invariant 3): expiry is a deny, never
	// a silent pass — Decide refuses past-deadline approvals anyway; the
	// sweeper flips state and writes the audit rows between decides.
	sweepEvery := envOr("GATE_APPROVAL_SWEEP_INTERVAL", time.Minute.String())
	sweepInterval, err := time.ParseDuration(sweepEvery)
	if err != nil {
		return fmt.Errorf("GATE_APPROVAL_SWEEP_INTERVAL %q is not a duration: %w", sweepEvery, err)
	}
	// Controllers (approval sweep, event forwarder, anchor/verifier) run
	// leader-only when leader election is on; every replica still serves
	// admission and eval.
	startControllers := func(controllerCtx context.Context) {
		go func() {
			ticker := time.NewTicker(sweepInterval)
			defer ticker.Stop()
			for {
				select {
				case <-controllerCtx.Done():
					return
				case <-ticker.C:
					g.SweepApprovals()
				}
			}
		}()
		if eventForwarder != nil {
			go eventForwarder.Run(controllerCtx, eventForwardEvery)
		}
		if anchorRunner != nil {
			go anchorRunner.Run(controllerCtx)
		}
	}
	if leaderElection {
		ns := envOr("GATE_LEASE_NAMESPACE", envOr("POD_NAMESPACE", "weftplane-system"))
		name := envOr("GATE_LEASE_NAME", "weftplane-gate")
		identity := envOr("GATE_LEASE_IDENTITY", envOr("POD_NAME", hostnameOr("gate")))
		cfg, err := leaderelection.InClusterConfig(ns, name, identity)
		if err != nil {
			return fmt.Errorf("GATE_LEADER_ELECTION=on requires in-cluster credentials: %w", err)
		}
		cfg.Log = log
		cfg.OnError = recordLeaderErr
		cfg.OnReadiness = setLeaderReadyErr
		cfg.OnStartedLeading = func(leaderCtx context.Context) {
			log.Info("acquired leadership; starting controllers", "lease", ns+"/"+name, "identity", identity)
			startControllers(leaderCtx)
		}
		cfg.OnStoppedLeading = func() {
			log.Warn("lost leadership; controllers stopped", "lease", ns+"/"+name)
		}
		go func() {
			if err := leaderelection.Run(ctx, cfg); err != nil {
				log.Error("leader election failed", "err", err)
				wrapped := fmt.Errorf("leader election stopped: %w", err)
				recordLeaderErr(wrapped)
				setLeaderReadyErr(wrapped)
			}
		}()
		log.Info("leader election enabled", "lease", ns+"/"+name, "identity", identity)
	} else {
		startControllers(ctx)
	}
	log.Info("weftplane-gate listening", "ops", opsAddr, "admission", admitAddr, "tls", haveTLS, "webhook", webhookAddr, "webhookTLS", haveWebhookTLS, "enforced", enforced)

	var once sync.Once
	shutdown := func() {
		once.Do(func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = opsSrv.Shutdown(shutdownCtx)
			_ = admitSrv.Shutdown(shutdownCtx)
			if webhookSrv != nil {
				_ = webhookSrv.Shutdown(shutdownCtx)
			}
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
	return resolveCertPair(cert, key, "WEFTPLANE_GATE_TLS_CERT", "WEFTPLANE_GATE_TLS_KEY")
}

func resolveCertPair(cert, key, certEnv, keyEnv string) (bool, error) {
	if (cert != "") != (key != "") {
		return false, fmt.Errorf("%s and %s must be set together", certEnv, keyEnv)
	}
	return cert != "", nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) (bool, error) {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return fallback, nil
	}
	switch v {
	case "1", "true", "on", "yes":
		return true, nil
	case "0", "false", "off", "no":
		return false, nil
	default:
		return false, fmt.Errorf("%s %q is not a boolean", key, v)
	}
}

func envDuration(key, fallback string) (time.Duration, error) {
	raw := envOr(key, fallback)
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s %q is not a duration: %w", key, raw, err)
	}
	return d, nil
}

func envInt(key string, fallback int) (int, error) {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s %q is not an integer: %w", key, raw, err)
	}
	return n, nil
}

func hostnameOr(fallback string) string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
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
