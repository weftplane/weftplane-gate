// Package runtimepolicy serves the compiled per-release wfpolicy/v1
// runtime document to the Gateway (design-gate §5.9) over the
// internal mTLS surface. Gate is the authority on compilation; the typed
// document shape is the Gateway's internal/policy.Document — here the
// document is opaque bytes, consumed whole or not at all.
package runtimepolicy

import (
	"context"
	"errors"
	"log/slog"

	"connectrpc.com/connect"

	"github.com/weftplane/weftplane-gate/internal/gatev1"
	"github.com/weftplane/weftplane-gate/internal/peerctx"
)

// Schema is the wfpolicy/v1 document schema (co-owned with the Gateway's
// policy.SchemaVersion).
const Schema = "wfpolicy/v1"

// ErrNotFound reports no compiled document for a digest. The connect
// surface maps it to CodeNotFound; the Gateway negative-caches the miss
// and denies policy-unavailable.
var ErrNotFound = errors.New("runtimepolicy: no compiled document for release digest")

// Source is the compiled-document seam; NotFoundSource is the
// fail-closed placeholder and the per-release compilation map implements it.
type Source interface {
	Get(ctx context.Context, releaseDigest string) ([]byte, error)
}

// NotFoundSource is the fail-closed placeholder source (§5.9): every
// digest misses — the Gateway denies
// policy-unavailable, never a best-effort allow.
type NotFoundSource struct{}

func (NotFoundSource) Get(context.Context, string) ([]byte, error) {
	return nil, ErrNotFound
}

// Server answers RuntimePolicyService.Get on the shared 9443 mux. Authn is
// handler-level (design-gateway §5.9): the caller must present a verified
// client cert whose principal — extracted by peerctx — is allowlisted
// byte-exactly. The listener keeps VerifyClientCertIfGiven so the
// cert-less kube-apiserver webhook stays ratifiable; this surface refuses
// anything the extraction could not authenticate.
type Server struct {
	src   Source
	allow map[string]bool
	log   *slog.Logger
}

// NewServer builds the Get server for an allowlist of principals (e.g.
// sa/gateway, from GATE_POLICY_CLIENTS). Entries match byte-exactly — no
// trimming or case-folding — and an empty allowlist refuses everything,
// fail-closed.
func NewServer(src Source, allow []string, log *slog.Logger) *Server {
	m := make(map[string]bool, len(allow))
	for _, a := range allow {
		if a == "" {
			// A trailing/double comma in GATE_POLICY_CLIENTS must not mint an
			// empty allowlist key: the no-identity check runs first TODAY, and
			// an "" key would authenticate cert-less callers if that ever
			// reordered.
			continue
		}
		m[a] = true
	}
	if log == nil {
		log = slog.Default()
	}
	return &Server{src: src, allow: m, log: log}
}

// Get returns the compiled document for the requested artifact pin.
func (s *Server) Get(ctx context.Context, req *connect.Request[gatev1.RuntimePolicyGetRequest]) (*connect.Response[gatev1.RuntimePolicyGetResponse], error) {
	principal, ok := peerctx.FromContext(ctx)
	if !ok {
		s.log.Warn("runtimepolicy: refused request without a verified client cert")
		return nil, connect.NewError(connect.CodePermissionDenied,
			errors.New("runtimepolicy: caller not authorized"))
	}
	if !s.allow[principal] {
		// The extracted principal is the peer identity, not cert material —
		// logging it makes allowlist misconfiguration observable (the
		// expected principal shows up, the deny is reproducible).
		s.log.Warn("runtimepolicy: principal not allowlisted", "principal", principal)
		return nil, connect.NewError(connect.CodePermissionDenied,
			errors.New("runtimepolicy: caller not authorized"))
	}
	digest := req.Msg.GetReleaseDigest()
	if digest == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("release_digest is required"))
	}
	doc, err := s.src.Get(ctx, digest)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, connect.NewError(connect.CodeNotFound, ErrNotFound)
		}
		return nil, connect.NewError(connect.CodeInternal,
			errors.New("runtimepolicy: document lookup failed"))
	}
	return connect.NewResponse(&gatev1.RuntimePolicyGetResponse{
		Schema:   Schema,
		Document: doc,
	}), nil
}
