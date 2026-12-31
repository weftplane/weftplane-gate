package admission

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/weftplane/weftplane-gate/internal/anchor"
	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/gatev1/gatev1connect"
	"github.com/weftplane/weftplane-gate/internal/peerctx"
	"github.com/weftplane/weftplane-gate/internal/policy"
	"github.com/weftplane/weftplane-gate/internal/runtimepolicy"
)

// maxAdmissionBodyBytes bounds POST /admission bodies on both the 9443 and
// 9444 listeners. An oversized review is denied fail-closed as an
// AdmissionReview response (allowed=false, status.code 413) with HTTP 200,
// matching the undecodable-review convention the apiserver expects.
const maxAdmissionBodyBytes = 4 << 20

// Handler serves the 9443 surface (§7.2): POST /admission (the VWC webhook),
// POST /v1/eval (advisory eval API), GET /v1/audit/tail and /v1/audit/verify
// (decision/audit read surface), and the GateService ConnectRPC — the
// contract-identical proto transport of /v1/eval. TLS terminates here; the
// JSON shapes below are the C5 contract either way.
//
// A non-nil rp mounts the RuntimePolicy distribution service (§5.9)
// — main builds it only with a client CA configured, since the
// surface is useless without peer identity. Peer-principal extraction
// rides the whole mux: it enforces nothing (cert-less callers carry no
// identity); the per-caller surfaces refuse on their own.
func Handler(g *Gate, rp ...*runtimepolicy.Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /admission", g.serveAdmission)
	mux.HandleFunc("POST /v1/eval", g.serveEval)
	mux.HandleFunc("GET /v1/audit/tail", g.serveTail)
	mux.HandleFunc("GET /v1/audit/verify", g.serveVerify)
	mux.HandleFunc("GET /v1/audit/anchors", g.serveAnchors)
	pattern, h := gatev1connect.NewGateServiceHandler(NewConnectServer(g))
	mux.Handle(pattern, h)
	apattern, ah := gatev1connect.NewApprovalServiceHandler(NewApprovalServer(g))
	mux.Handle(apattern, ah)
	if len(rp) > 0 && rp[0] != nil {
		rpattern, rh := gatev1connect.NewRuntimePolicyServiceHandler(rp[0])
		mux.Handle(rpattern, rh)
	}
	return peerctx.ExtractIdentity(mux)
}

// WebhookHandler is the dedicated webhook HTTPS listener's handler: POST
// /admission only, reusing the same Gate wiring as the 9443 surface. Every
// other path or method is 404.
func WebhookHandler(g *Gate) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/admission" {
			http.NotFound(w, r)
			return
		}
		g.serveAdmission(w, r)
	})
}

// WithHealthz mounts liveness-only GET /healthz ahead of the admission
// handler on the 9443 surface: Core's §7.9 policy-watch probe GETs
// CORE_GATE_URL + /healthz here, and the kube liveness probe carries no
// client cert — so the route must sit outside RequireVerifiedPeer.
// Liveness only (process up), mirroring the ops surface: input outages
// deny with a cause rather than failing health.
func WithHealthz(next http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/", next)
	return mux
}

// PeerOption configures RequireVerifiedPeer.
type PeerOption func(*peerPolicy)

type peerPolicy struct {
	dedicatedWebhook bool
}

// WithDedicatedWebhook states whether the dedicated webhook TLS listener
// (9444) is active. When active, cert-less POST /admission on 9443 is
// refused: the apiserver reaches /admission through the dedicated listener,
// so the 9443 cert-less exemption closes (verified mTLS peers keep the
// defense-in-depth path). When inactive (legacy/standalone dev mode), the
// cert-less /admission exemption on 9443 is preserved.
func WithDedicatedWebhook(active bool) PeerOption {
	return func(p *peerPolicy) { p.dedicatedWebhook = active }
}

// RequireVerifiedPeer wraps the 9443 handler; main installs it ALWAYS
// (3b MEDIUM-1, G-3): every route except the kube-apiserver webhook
// demands a verified client certificate with an EXTRACTABLE principal.
// Cert-less callers reach only POST /admission when the dedicated webhook
// listener is inactive (WithDedicatedWebhook(false)); with it active,
// cert-less /admission is 401 too and everything else is 401 regardless.
// A chain that verifies but names no principal (no URI SAN, no CN — the
// G-1 rider) is refused with the rest: the per-caller surfaces consume
// peerctx.FromContext, which is populated iff IdentityFromTLS succeeds,
// so the wrapper and the extractor must agree on the same derivation.
// With no client CA configured no verified chain can exist, so the same
// wrapper refuses the identity-bearing surfaces (eval, audit reads,
// approvals, ConnectRPC) outright rather than serve them unauthenticated.
func RequireVerifiedPeer(next http.Handler, opts ...PeerOption) http.Handler {
	var p peerPolicy
	for _, opt := range opts {
		opt(&p)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := peerctx.IdentityFromTLS(r.TLS); !ok {
			if r.Method == http.MethodPost && r.URL.Path == "/admission" {
				if p.dedicatedWebhook {
					http.Error(w, "cert-less /admission is served only by the dedicated webhook listener", http.StatusUnauthorized)
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// admissionRequest is the k8s admission.k8s.io/v1 review request body (§5.1).
type admissionRequest struct {
	UID       string `json:"uid"`
	Operation string `json:"operation"`
	Kind      struct {
		Group   string `json:"group"`
		Version string `json:"version"`
		Kind    string `json:"kind"`
	} `json:"kind"`
	Name      string `json:"name,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	// DryRun is set on kubectl --dry-run=server and apiserver-side dry-run
	// admissions. The VWC declares sideEffects: NoneOnDryRun, so the handler
	// must honor the flag: the verdict is still evaluated and returned, but
	// the write-ahead row, approval binding, condition stamp, and runtime
	// document compile are skipped (a dry run must not mutate Gate state).
	DryRun   *bool `json:"dryRun,omitempty"`
	UserInfo struct {
		Username string `json:"username"`
	} `json:"userInfo"`
	Object json.RawMessage `json:"object,omitempty"`
}

type admissionEnvelope struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Request    *admissionRequest  `json:"request,omitempty"`
	Response   *admissionResponse `json:"response,omitempty"`
}

type admissionResponse struct {
	UID     string           `json:"uid"`
	Allowed bool             `json:"allowed"`
	Status  *admissionStatus `json:"status,omitempty"`
}

type admissionStatus struct {
	Code    int    `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

func (g *Gate) serveAdmission(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdmissionBodyBytes)
	var env admissionEnvelope
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil || env.Request == nil {
		// Undecodable review: fail closed — the apiserver holds the write
		// (failurePolicy: Fail) and reports this body. Oversized bodies get
		// their own denial with status.code 413.
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusOK, denied(fmt.Sprintf("admission request body exceeds %d MiB limit", maxAdmissionBodyBytes>>20), http.StatusRequestEntityTooLarge))
			return
		}
		writeJSON(w, http.StatusOK, denied("undecodable AdmissionReview", http.StatusBadRequest))
		return
	}
	req := env.Request
	// Defense-in-depth over the VWC (§5.1 matches CREATE/UPDATE on the
	// three kinds): anything else arriving is a misconfiguration — deny
	// fail-closed rather than evaluate.
	if req.Operation != "CREATE" && req.Operation != "UPDATE" {
		writeJSON(w, http.StatusOK, deniedUID(req.UID,
			"denied by policy: operation "+req.Operation+" is not evaluated by Gate (webhook matches CREATE/UPDATE)", http.StatusUnprocessableEntity))
		return
	}
	if !matchedKind(req.Kind.Kind) {
		writeJSON(w, http.StatusOK, deniedUID(req.UID,
			"denied by policy: kind "+req.Kind.Kind+" is not matched by Gate policy", http.StatusUnprocessableEntity))
		return
	}
	ev := &Evaluation{
		RequestID:  req.UID,
		Username:   req.UserInfo.Username,
		Operation:  req.Operation,
		DryRun:     req.DryRun != nil && *req.DryRun,
		Kind:       req.Kind.Kind,
		Subject:    audit.Subject{Kind: req.Kind.Kind, Namespace: req.Namespace, Name: req.Name},
		Object:     req.Object,
		SpecDigest: specDigest(req.Object),
		Repo:       specRepo(req.Object),
		Digest:     specDigest(req.Object),
	}
	v, err := g.Admit(r.Context(), ev)
	if err != nil {
		writeJSON(w, http.StatusOK, denied("gate internal error: "+err.Error(), http.StatusInternalServerError))
		return
	}
	// Park posture: a require-approval verdict ALLOWS the write —
	// the pause is the §6.4 condition (ApprovalPending), not a deny. The
	// binding + decision row already happened in Admit; binding failure
	// denied fail-closed above. The eval API (core's precheck) keeps the
	// raw require-approval verdict so core can answer 202 awaiting_approval.
	resp := &admissionResponse{UID: req.UID, Allowed: v.Decision == audit.DecisionAllow ||
		v.Decision == audit.DecisionRequireApproval}
	if !resp.Allowed {
		resp.Status = &admissionStatus{Code: 422, Message: v.Message}
	}
	writeJSON(w, http.StatusOK, admissionEnvelope{
		APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview", Response: resp})
}

func denied(msg string, code int) admissionEnvelope {
	return deniedUID("", msg, code)
}

// deniedUID is denied with the request uid echoed — the apiserver
// correlates review responses by uid, so every deny with a readable
// request carries it (the undecodable-review path has none to echo).
func deniedUID(uid, msg string, code int) admissionEnvelope {
	return admissionEnvelope{
		APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview",
		Response: &admissionResponse{UID: uid, Allowed: false, Status: &admissionStatus{Code: code, Message: msg}},
	}
}

// evalResponse is the §6.2 eval API contract ({decision, decisionId,
// ruleIds}) plus the audit-mode would_decision and unevaluated detail.
type evalResponse struct {
	Decision      string               `json:"decision"`
	DecisionID    string               `json:"decisionId"`
	RuleIDs       []string             `json:"ruleIds"`
	WouldDecision string               `json:"wouldDecision,omitempty"`
	WouldRuleIDs  []string             `json:"wouldRuleIds,omitempty"`
	Unevaluated   []policy.Unevaluated `json:"unevaluated,omitempty"`
	PolicySetHash string               `json:"policySetHash"`
	Message       string               `json:"message,omitempty"`
}

// evalRequest is the advisory eval API input (§6.2): Core (or the CLI
// pre-checks) supplies only the subject and artifact reference — Gate
// assembles its own inputs (records via C2, verification re-run, identity,
// quota) and trusts none of the caller's facts (§5.7, §5.8).
type evalRequest struct {
	EvalPoint  string          `json:"evalPoint"`
	RequestID  string          `json:"requestId"`
	Username   string          `json:"username"`
	Kind       string          `json:"kind"`
	Namespace  string          `json:"namespace"`
	Name       string          `json:"name"`
	Workspace  string          `json:"workspace"`
	SpecDigest string          `json:"specDigest"`
	Repo       string          `json:"repo"`
	Digest     string          `json:"digest"`
	Object     json.RawMessage `json:"object"`
	Operation  string          `json:"operation"`
}

var advisoryEvalPoints = map[string]bool{
	audit.EvalPublish: true, audit.EvalPromotion: true,
	audit.EvalDeployPrecheck: true, audit.EvalFleetPreflight: true,
}

// Core authenticates the end user and forwards the resolved principal over
// mTLS as sa/core (design-core §3.2); it is the one verified peer allowed to
// assert an actor other than itself.
const (
	corePeerIdentity = "sa/core"
	corePeerSPIFFE   = "spiffe://weftplane/ns/weftplane/sa/core"
)

func isCorePeer(peer string) bool {
	return peer == corePeerIdentity || peer == corePeerSPIFFE
}

// bindForwardedActor resolves the §6.2 username from the
// forwarded actor, bound to the verified peer: a header naming a
// different principal than the client cert refuses — the header is an
// assertion, the cert is the proof, and identity/quota inputs resolve
// under whatever name wins. Only the verified Core proxy peer (sa/core) may
// forward a principal different from itself. An authenticated peer with no
// header binds the username itself (the body username is advisory); with
// no verified peer (no client CA — the surface refuses at startup) the
// header/body behavior is unchanged. ok is false when the binding refused.
func bindForwardedActor(ctx context.Context, header, bodyUser string) (string, bool) {
	username := bodyUser
	if header != "" {
		username = header
	}
	peer, ok := peerctx.FromContext(ctx)
	if !ok {
		return username, true
	}
	if header != "" && header != peer && !isCorePeer(peer) {
		return "", false
	}
	if header == "" {
		return peer, true
	}
	return username, true
}

func (g *Gate) serveEval(w http.ResponseWriter, r *http.Request) {
	var req evalRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeProblem(w, http.StatusBadRequest, "undecodable eval request")
		return
	}
	if !advisoryEvalPoints[req.EvalPoint] {
		writeProblem(w, http.StatusBadRequest, "evalPoint must be one of publish|promotion|deploy-precheck|fleet-preflight")
		return
	}
	username, ok := bindForwardedActor(r.Context(), r.Header.Get("X-Weftplane-Actor-Id"), req.Username)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, "X-Weftplane-Actor-Id does not match the verified peer identity")
		return
	}
	ev := &Evaluation{
		EvalPoint:  req.EvalPoint,
		RequestID:  req.RequestID,
		Username:   username,
		Operation:  req.Operation,
		Kind:       req.Kind,
		Subject:    audit.Subject{Kind: req.Kind, Namespace: req.Namespace, Name: req.Name},
		Workspace:  req.Workspace,
		SpecDigest: req.SpecDigest,
		Repo:       req.Repo,
		Digest:     req.Digest,
		Object:     req.Object,
	}
	v, err := g.Evaluate(r.Context(), ev)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "gate internal error: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, evalResponse{
		Decision:      v.Decision,
		DecisionID:    v.DecisionID,
		RuleIDs:       v.RuleIDs,
		WouldDecision: v.WouldDecision,
		WouldRuleIDs:  v.WouldRuleIDs,
		PolicySetHash: v.PolicySetHash,
		Message:       v.Message,
	})
}

func (g *Gate) serveTail(w http.ResponseWriter, r *http.Request) {
	n := 20
	if s := r.URL.Query().Get("n"); s != "" {
		parsed, err := strconv.Atoi(s)
		if err != nil || parsed < 0 {
			writeProblem(w, http.StatusBadRequest, "n must be a non-negative integer")
			return
		}
		n = parsed
	}
	store, ok := g.Writer.(audit.Chain)
	if !ok {
		writeProblem(w, http.StatusNotImplemented, "decision store does not support reads")
		return
	}
	decisions, err := store.Tail(n)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "decision store read failed")
		return
	}
	out := make([]audit.Projection, 0, len(decisions))
	for _, d := range decisions {
		out = append(out, d.Project())
	}
	writeJSON(w, http.StatusOK, map[string]any{"decisions": out})
}

func (g *Gate) serveVerify(w http.ResponseWriter, r *http.Request) {
	store, ok := g.Writer.(audit.Chain)
	if !ok {
		writeProblem(w, http.StatusNotImplemented, "decision store does not support reads")
		return
	}
	head, length, err := store.Head()
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "decision store read failed")
		return
	}
	body := map[string]any{
		"valid":  true,
		"head":   "sha256:" + hex.EncodeToString(head),
		"length": length,
	}
	if err := store.Verify(); err != nil {
		body["valid"] = false
		body["errors"] = []string{err.Error()}
	}
	writeJSON(w, http.StatusOK, body)
}

// serveAnchors serves the §4.2 anchor read surface with on-read verification:
// each anchor's head_hash is checked against the retained decision at
// head_length (a pruned head reports verifiable=false rather than failing).
func (g *Gate) serveAnchors(w http.ResponseWriter, r *http.Request) {
	limit := 20
	if s := r.URL.Query().Get("limit"); s != "" {
		parsed, err := strconv.Atoi(s)
		if err != nil || parsed < 1 || parsed > 100 {
			writeProblem(w, http.StatusBadRequest, "limit must be an integer between 1 and 100")
			return
		}
		limit = parsed
	}
	store, ok := g.Writer.(audit.ChainLedger)
	if !ok {
		writeProblem(w, http.StatusNotImplemented, "decision store does not support audit anchors")
		return
	}
	anchors, err := anchor.List(store, limit)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "audit anchor read failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"anchors": anchors})
}

// specDigest probes the CR spec for the artifact digest (§4.6: the pin
// annotation exists so policy engines can read the pin without schema
// awareness; the spec digest is the equality anchor). Known shapes, per
// the frozen CRDs: spec.artifact.digest (AgentRelease),
// spec.source.image.digest (MCPArtifact image source),
// spec.instructions.artifactRef.digest (AgentDefinition), spec.digest.
func specDigest(obj json.RawMessage) string {
	return probeString(obj, []string{
		"spec.artifact.digest",
		"spec.source.image.digest",
		"spec.instructions.artifactRef.digest",
		"spec.digest",
	})
}

// specRepo probes the CR spec for the artifact repository, mirroring
// specDigest's shapes.
func specRepo(obj json.RawMessage) string {
	return probeString(obj, []string{
		"spec.artifact.repository",
		"spec.source.image.repository",
		"spec.instructions.artifactRef.repository",
		"spec.repository",
	})
}

func probeString(obj json.RawMessage, paths []string) string {
	for _, path := range paths {
		if v, ok := jsonPath(obj, path); ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

// jsonPath resolves a dotted path of map keys in decoded JSON.
func jsonPath(obj json.RawMessage, path string) (any, bool) {
	if len(obj) == 0 {
		return nil, false
	}
	var cur any
	if err := json.Unmarshal(obj, &cur); err != nil {
		return nil, false
	}
	for _, seg := range splitPath(path) {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[seg]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func splitPath(path string) []string {
	var out []string
	start := 0
	for i := 0; i < len(path); i++ {
		if path[i] == '.' {
			out = append(out, path[start:i])
			start = i + 1
		}
	}
	return append(out, path[start:])
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeProblem(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "about:blank",
		"status": code,
		"title":  msg,
	})
}
