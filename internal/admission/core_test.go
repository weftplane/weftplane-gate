package admission

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/corev1"
	"github.com/weftplane/weftplane-gate/internal/corev1/corev1connect"
	"github.com/weftplane/weftplane-gate/internal/policy"
	"github.com/weftplane/weftplane-gate/internal/verify"
)

// TestRequireVerifiedPeer pins 3b MEDIUM-1: with a client CA configured,
// cert-less callers reach only POST /admission; verified peers reach all.
func TestRequireVerifiedPeer(t *testing.T) {
	g, _, _, _ := testGate(t)
	h := RequireVerifiedPeer(Handler(g))

	req := httptest.NewRequest(http.MethodPost, "/admission", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusUnauthorized {
		t.Error("webhook must stay reachable cert-less")
	}

	req = httptest.NewRequest(http.MethodGet, "/v1/audit/tail", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("cert-less audit read = %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/weftplane.gate.v1.GateService/Eval", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("cert-less Connect eval = %d, want 401", rec.Code)
	}

	verified := httptest.NewRequest(http.MethodGet, "/v1/audit/tail", nil)
	verified.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{
		Subject: pkix.Name{CommonName: "sa/core"},
	}}}}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verified)
	if rec.Code == http.StatusUnauthorized {
		t.Error("verified peer must not be rejected")
	}
	// G-1 rider: a chain that verifies but names no principal (no URI
	// SAN, no CN) is refused like a cert-less connection — the per-caller
	// surfaces consume peerctx, which can never be populated from it.
	principalless := httptest.NewRequest(http.MethodPost, "/v1/eval", nil)
	principalless.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, principalless)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("principal-less verified chain = %d, want 401", rec.Code)
	}
}

// fakeCore is a Core internal-API stand-in with programmable answers.
type fakeCore struct {
	corev1connect.UnimplementedInternalServiceHandler
	identity *corev1.Identity // nil => unmapped (CodeNotFound)
	role     string
	quota    *corev1.QuotaSnapshot
	servedAt time.Time
}

func (f *fakeCore) ResolveIdentity(_ context.Context, _ *connect.Request[corev1.ResolveIdentityRequest]) (*connect.Response[corev1.ResolveIdentityResponse], error) {
	if f.identity == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("unmapped"))
	}
	return connect.NewResponse(&corev1.ResolveIdentityResponse{Identity: f.identity}), nil
}

func (f *fakeCore) QuotaSnapshot(_ context.Context, req *connect.Request[corev1.QuotaSnapshotRequest]) (*connect.Response[corev1.QuotaSnapshotResponse], error) {
	if f.quota == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no quota"))
	}
	// Server-side re-derivation: a workspace contradicting the mapping is refused.
	if f.identity != nil && req.Msg.GetWorkspace() != f.identity.GetWorkspace() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("workspace mismatch"))
	}
	resp := &corev1.QuotaSnapshot{
		Workspace: f.quota.GetWorkspace(), Kind: f.quota.GetKind(),
		Max: f.quota.GetMax(), Used: f.quota.GetUsed(),
	}
	if !f.servedAt.IsZero() {
		resp.ServedAt = timestamppb.New(f.servedAt)
	}
	return connect.NewResponse(&corev1.QuotaSnapshotResponse{Quota: resp}), nil
}

func newCoreSrv(t *testing.T, f *fakeCore) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(corev1connect.NewInternalServiceHandler(f))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestCoreIdentityMapped(t *testing.T) {
	url := newCoreSrv(t, &fakeCore{identity: &corev1.Identity{Principal: "0192p", Workspace: "ws-1", EffectiveRole: "deployer"}})
	ci, err := NewCoreIdentity(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := ci.Resolve(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !id.Mapped || id.Workspace != "ws-1" || id.Principal != "0192p" {
		t.Errorf("mapping wrong: %+v", id)
	}
	if len(id.Roles) != 1 || id.Roles[0] != "deployer" {
		t.Errorf("effective role not carried: %+v", id.Roles)
	}
}

func TestCoreIdentityUnmappedIsAnswer(t *testing.T) {
	// CodeNotFound is the contract's unmapped answer: Mapped=false, no
	// error — the baseline names identity-mapped, not inputs-unavailable.
	url := newCoreSrv(t, &fakeCore{})
	ci, _ := NewCoreIdentity(url, nil)
	id, err := ci.Resolve(context.Background(), "ghost")
	if err != nil {
		t.Fatalf("unmapped must be an answer: %v", err)
	}
	if id.Mapped {
		t.Errorf("unmapped identity resolved as mapped: %+v", id)
	}
}

func TestCoreClientsFailClosed(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	url := srv.URL
	srv.Close() // transport dead
	ci, _ := NewCoreIdentity(url, nil)
	if _, err := ci.Resolve(context.Background(), "alice"); err == nil {
		t.Error("identity must error with Core unreachable (deny fail-closed)")
	}
	cq, _ := NewCoreQuotas(url, nil)
	if _, err := cq.Snapshot(context.Background(), "alice", "ws-1", "releases"); err == nil {
		t.Error("quota must error with Core unreachable (deny fail-closed)")
	}
}

func TestCoreQuotasSnapshot(t *testing.T) {
	url := newCoreSrv(t, &fakeCore{
		identity: &corev1.Identity{Principal: "0192p", Workspace: "ws-1"},
		quota:    &corev1.QuotaSnapshot{Workspace: "ws-1", Kind: "releases", Max: 10, Used: 3},
		servedAt: time.Now(),
	})
	cq, _ := NewCoreQuotas(url, nil)
	q, err := cq.Snapshot(context.Background(), "alice", "ws-1", "releases")
	if err != nil {
		t.Fatal(err)
	}
	if q.Max != 10 || q.Used != 3 || q.Kind != "releases" || q.StaleSeconds != 0 {
		t.Errorf("snapshot wrong: %+v", q)
	}

	// A workspace contradicting the answer's own mapping is refused
	// client-side too (Core refuses it first via server-side re-derivation).
	if _, err := cq.Snapshot(context.Background(), "alice", "other-ws", "releases"); err == nil {
		t.Error("workspace mismatch must error (denyInputsUnavailable)")
	}

	// No quota for the dimension: CodeNotFound maps to ErrNoQuota.
	empty := newCoreSrv(t, &fakeCore{identity: &corev1.Identity{Principal: "0192p", Workspace: "ws-1"}})
	cq2, _ := NewCoreQuotas(empty, nil)
	if _, err := cq2.Snapshot(context.Background(), "alice", "ws-1", "releases"); !errors.Is(err, ErrNoQuota) {
		t.Errorf("CodeNotFound should map to ErrNoQuota, got %v", err)
	}
}

func TestCoreQuotasStalenessCarried(t *testing.T) {
	// served_at 90s old must surface as StaleSeconds=90 so the policy
	// layer's MaxStalenessSeconds bound denies unevaluated (§5.5).
	url := newCoreSrv(t, &fakeCore{
		identity: &corev1.Identity{Principal: "0192p", Workspace: "ws-1"},
		quota:    &corev1.QuotaSnapshot{Workspace: "ws-1", Kind: "releases", Max: 10, Used: 1},
		servedAt: time.Now().Add(-90 * time.Second),
	})
	cq, _ := NewCoreQuotas(url, nil)
	q, err := cq.Snapshot(context.Background(), "alice", "ws-1", "releases")
	if err != nil {
		t.Fatal(err)
	}
	if q.StaleSeconds != 90 {
		t.Errorf("StaleSeconds = %d, want 90", q.StaleSeconds)
	}
}

// TestCoreQuotasServedAtValidation pins the served_at validation: a nil served_at or one
// in the future beyond small skew errors (denyInputsUnavailable); small
// future skew clamps to fresh.
func TestCoreQuotasServedAtValidation(t *testing.T) {
	id := &corev1.Identity{Principal: "0192p", Workspace: "ws-1"}
	mk := func(servedAt time.Time) *fakeCore {
		return &fakeCore{
			identity: id,
			quota:    &corev1.QuotaSnapshot{Workspace: "ws-1", Kind: "releases", Max: 10, Used: 1},
			servedAt: servedAt,
		}
	}

	cq, _ := NewCoreQuotas(newCoreSrv(t, mk(time.Time{})), nil) // nil served_at
	if _, err := cq.Snapshot(context.Background(), "alice", "ws-1", "releases"); err == nil {
		t.Error("nil served_at must error")
	}

	cq, _ = NewCoreQuotas(newCoreSrv(t, mk(time.Now().Add(10*time.Minute))), nil)
	if _, err := cq.Snapshot(context.Background(), "alice", "ws-1", "releases"); err == nil {
		t.Error("served_at far in the future must error")
	}

	cq, _ = NewCoreQuotas(newCoreSrv(t, mk(time.Now().Add(30*time.Second))), nil)
	q, err := cq.Snapshot(context.Background(), "alice", "ws-1", "releases")
	if err != nil {
		t.Fatalf("small future skew must clamp, got %v", err)
	}
	if q.StaleSeconds != 0 {
		t.Errorf("clamped skew should be fresh, got %d", q.StaleSeconds)
	}
}

// TestCoreIdentityEchoMismatch pins the echo check: a mapping whose echo does
// not match the requested principal errors (audit-row integrity).
func TestCoreIdentityEchoMismatch(t *testing.T) {
	url := newCoreSrv(t, &fakeCore{identity: &corev1.Identity{
		Principal: "0192p", Workspace: "ws-1", RequestedPrincipal: "someone-else",
	}})
	ci, _ := NewCoreIdentity(url, nil)
	if _, err := ci.Resolve(context.Background(), "alice"); err == nil || !strings.Contains(err.Error(), "echoes") {
		t.Errorf("echo mismatch must error, got %v", err)
	}

	ok := newCoreSrv(t, &fakeCore{identity: &corev1.Identity{
		Principal: "0192p", Workspace: "ws-1", RequestedPrincipal: "alice",
	}})
	ci, _ = NewCoreIdentity(ok, nil)
	if _, err := ci.Resolve(context.Background(), "alice"); err != nil {
		t.Errorf("matching echo must pass, got %v", err)
	}
}

// TestCoreTransport pins 3b MEDIUM-2a: plain transport when unconfigured,
// config error on a half-set keypair.
func TestCoreTransport(t *testing.T) {
	t.Setenv("GATE_CORE_TLS_CERT", "")
	t.Setenv("GATE_CORE_TLS_KEY", "")
	t.Setenv("GATE_CORE_TLS_CA", "")
	hc, err := CoreTransport()
	if err != nil || hc == nil {
		t.Errorf("unconfigured transport must be plain, got %v / %v", hc, err)
	}

	t.Setenv("GATE_CORE_TLS_CERT", "/tmp/nonexistent.pem")
	if _, err := CoreTransport(); err == nil || !strings.Contains(err.Error(), "set together") {
		t.Errorf("half-set keypair must error, got %v", err)
	}
}

// TestAdmissionUnmappedViaCore runs the full path with the real client on
// an unmapped principal: deny via the baseline identity-mapped rule, not
// the inputs-unavailable reason.
func TestAdmissionUnmappedViaCore(t *testing.T) {
	url := newCoreSrv(t, &fakeCore{})
	ci, err := NewCoreIdentity(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.NewEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	g := &Gate{
		Engine:   engine,
		Identity: ci,
		// Healthy records/quota so the ONLY failing input is the identity:
		// the baseline then names identity-mapped rather than an earlier
		// inputs-unavailable deny shadowing it. Unmapped => ev.Workspace=""
		// so the record key carries the empty workspace.
		Records: NewStubRecords(map[string]policy.Artifact{
			"|" + testRepo + "|" + testDigest: {Digest: testDigest, PublishState: "committed", VisibleForDeploy: true},
		}),
		Quotas:   &StubQuota{Quota: policy.Quota{Kind: "releases", Max: 10, Used: 1, StaleSeconds: 0}},
		Verifier: &stubVerifier{res: map[string]verify.Result{testDigest: {Status: verify.StatusVerified, CheckedAt: testNow}}},
		Writer:   audit.NewStore(),
		GateSA:   "system:serviceaccount:weftplane-system:weftplane-gate",
	}
	v, err := g.Admit(context.Background(), &Evaluation{
		RequestID: "req-unmapped", Username: "ghost", Operation: "CREATE", Kind: "AgentRelease",
		Subject: audit.Subject{Kind: "AgentRelease", Namespace: "acme", Name: "hello-sre"},
		Repo:    testRepo, Digest: testDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionDeny || v.Reason != audit.ReasonBaseline {
		t.Fatalf("want baseline deny for unmapped principal, got %+v", v)
	}
	if !containsID(v.RuleIDs, policy.RuleIdentityMapped) {
		t.Errorf("deny must name identity-mapped: %+v", v.RuleIDs)
	}
	if strings.Contains(v.Message, "not resolved") && !strings.Contains(v.Message, "ghost") {
		t.Errorf("deny should name the principal: %q", v.Message)
	}
}
