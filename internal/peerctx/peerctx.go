// Package peerctx extracts and carries the mTLS peer principal of a
// verified client certificate through the request context (design-gate
// §5.9): the 9443 listener proves the chain (ClientAuth
// VerifyClientCertIfGiven + RequireVerifiedPeer); this package is the
// per-caller identity split that surfaces demand individually —
// RuntimePolicy.Get allowlists sa/gateway byte-exactly.
package peerctx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
)

type ctxKey struct{}

// IdentityFromTLS derives the peer principal from the FIRST verified
// chain's leaf: the first URI SAN if the cert carries one, else the CN.
// The principal is matched byte-exactly downstream — no trimming,
// case-folding, or fallback chain (a cert presenting both a non-allowlisted
// URI SAN and an allowlisted CN is the URI SAN principal, full stop).
// ok is false without a verified chain or an extractable principal.
func IdentityFromTLS(cs *tls.ConnectionState) (string, bool) {
	if cs == nil || len(cs.VerifiedChains) == 0 {
		return "", false
	}
	cert := cs.VerifiedChains[0][0]
	if uri := firstURISAN(cert); uri != "" {
		return uri, true
	}
	if cn := cert.Subject.CommonName; cn != "" {
		return cn, true
	}
	return "", false
}

func firstURISAN(cert *x509.Certificate) string {
	if len(cert.URIs) == 0 {
		return ""
	}
	return cert.URIs[0].String()
}

// WithIdentity stashes the peer principal in ctx.
func WithIdentity(ctx context.Context, principal string) context.Context {
	return context.WithValue(ctx, ctxKey{}, principal)
}

// FromContext reports the peer principal extracted for this request;
// ok is false when the request arrived without a verified client cert.
func FromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(ctxKey{}).(string)
	return v, ok && v != ""
}

// ExtractIdentity stashes the verified peer principal in the request
// context before the handler chain runs. It enforces nothing on its own —
// surfaces consume FromContext and refuse per their own policy — so it is
// safe to mount across the whole 9443 listener (cert-less callers simply
// carry no identity).
func ExtractIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if principal, ok := IdentityFromTLS(r.TLS); ok {
			r = r.WithContext(WithIdentity(r.Context(), principal))
		}
		next.ServeHTTP(w, r)
	})
}
