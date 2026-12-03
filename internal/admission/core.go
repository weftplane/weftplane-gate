package admission

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"connectrpc.com/connect"

	"github.com/weftplane/weftplane-gate/internal/corev1"
	"github.com/weftplane/weftplane-gate/internal/corev1/corev1connect"
	"github.com/weftplane/weftplane-gate/internal/policy"
)

// maxClockSkew bounds the tolerated future-drift of Core's served_at
// (fleet NTP keeps real skew well under this).
const maxClockSkew = 120 * time.Second

// CoreTransport builds the http.Client for the Core internal API: mTLS
// with the sa/gate keypair and CA bundle when configured, plain
// transport otherwise (3b MEDIUM-2a — the chart wiring lands with Core's
// hub milestone).
func CoreTransport() (*http.Client, error) {
	certFile, keyFile, caFile := os.Getenv("GATE_CORE_TLS_CERT"), os.Getenv("GATE_CORE_TLS_KEY"), os.Getenv("GATE_CORE_TLS_CA")
	if certFile == "" && keyFile == "" && caFile == "" {
		return &http.Client{Timeout: 3 * time.Second}, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, errors.New("GATE_CORE_TLS_CERT and GATE_CORE_TLS_KEY must be set together")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if caFile != "" {
		caPEM, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("core CA bundle %s carries no PEM certificates", caFile)
		}
		cfg.RootCAs = pool
	}
	return &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}, nil
}

// UnavailableIdentity is the no-Core-configured source: every resolve
// errors so admissions deny fail-closed-inputs (§3.3, S-reg-1.1).
type UnavailableIdentity struct{}

func (UnavailableIdentity) Resolve(context.Context, string) (policy.Identity, error) {
	return policy.Identity{}, errors.New("core identity source not configured")
}

// UnavailableQuota is the no-Core-configured quota source, same posture.
type UnavailableQuota struct{}

func (UnavailableQuota) Snapshot(context.Context, string, string, string) (policy.Quota, error) {
	return policy.Quota{}, errors.New("core quota source not configured")
}

// CoreIdentity resolves identities through Core's internal API
// (weftplane.core.v1, §3.3). An unmapped principal resolves as
// Mapped=false — an answer, not an outage (the baseline names
// identity-mapped) — while transport failure errors so admissions deny
// fail-closed-inputs. The effective role is Core-computed;
// the gate never derives roles.
type CoreIdentity struct {
	client corev1connect.InternalServiceClient
}

// NewCoreIdentity builds the identity client. The http.Client is the
// transport seam: nil gives a 3s-timeout default; the chart wires the
// sa/gate keypair for mTLS at deployment time.
func NewCoreIdentity(baseURL string, hc *http.Client) (*CoreIdentity, error) {
	if baseURL == "" {
		return nil, errors.New("core identity: empty base URL")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 3 * time.Second}
	}
	return &CoreIdentity{client: corev1connect.NewInternalServiceClient(hc, baseURL)}, nil
}

func (c *CoreIdentity) Resolve(ctx context.Context, principal string) (policy.Identity, error) {
	res, err := c.client.ResolveIdentity(ctx, connect.NewRequest(&corev1.ResolveIdentityRequest{Principal: principal}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return policy.Identity{Principal: principal, Mapped: false}, nil
		}
		return policy.Identity{}, err
	}
	id := res.Msg.GetIdentity()
	// Echo check: the answer must correspond to the requested
	// principal, or the audit row would name a mapping Core never made
	// for this request. Absent echo (pre-hub Core) checks nothing.
	if echo := id.GetRequestedPrincipal(); echo != "" && echo != principal {
		return policy.Identity{}, fmt.Errorf("core identity: mapping echoes %q, requested %q", echo, principal)
	}
	if id.GetWorkspace() == "" {
		return policy.Identity{}, errors.New("core identity: mapping carried no workspace")
	}
	var roles []string
	if r := id.GetEffectiveRole(); r != "" {
		roles = []string{r}
	}
	return policy.Identity{
		Principal: id.GetPrincipal(),
		Workspace: id.GetWorkspace(),
		Roles:     roles,
		Mapped:    true,
	}, nil
}

// CoreQuotas serves the Core quota snapshot (§5.5). It sends the
// principal AND the mapped workspace so Core re-derives the mapping
// server-side: a refused mismatch errors (denyInputsUnavailable),
// never trusted. An unknown kind or unmapped principal is CodeNotFound =
// no configured quota (ErrNoQuota, unbounded pass per the seam); anything
// else errors so admissions deny fail-closed-inputs. Staleness comes from
// Core's served_at against the 60s bound (§5.5) enforced in policy.
type CoreQuotas struct {
	client corev1connect.InternalServiceClient
}

// NewCoreQuotas builds the quota client; nil http.Client gives the 3s
// default transport.
func NewCoreQuotas(baseURL string, hc *http.Client) (*CoreQuotas, error) {
	if baseURL == "" {
		return nil, errors.New("core quota: empty base URL")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 3 * time.Second}
	}
	return &CoreQuotas{client: corev1connect.NewInternalServiceClient(hc, baseURL)}, nil
}

func (c *CoreQuotas) Snapshot(ctx context.Context, principal, workspace, kind string) (policy.Quota, error) {
	res, err := c.client.QuotaSnapshot(ctx, connect.NewRequest(&corev1.QuotaSnapshotRequest{
		Principal: principal,
		Workspace: workspace,
		Kind:      kind,
	}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return policy.Quota{}, ErrNoQuota
		}
		return policy.Quota{}, err
	}
	q := res.Msg.GetQuota()
	if q.GetWorkspace() != workspace {
		return policy.Quota{}, errors.New("core quota: workspace mismatch")
	}
	served := q.GetServedAt()
	if served == nil {
		return policy.Quota{}, errors.New("core quota: snapshot carried no served_at")
	}
	stale := int(time.Since(served.AsTime()) / time.Second)
	if stale < 0 {
		// Future served_at beyond small skew is untrustworthy data, not a
		// clock quirk; denyInputsUnavailable.
		if stale < -int(maxClockSkew/time.Second) {
			return policy.Quota{}, errors.New("core quota: served_at too far in the future")
		}
		stale = 0
	}
	return policy.Quota{
		Kind:         q.GetKind(),
		Max:          int(q.GetMax()),
		Used:         int(q.GetUsed()),
		StaleSeconds: stale,
	}, nil
}
