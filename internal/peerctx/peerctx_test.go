package peerctx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// leaf builds a synthetic verified-chain leaf: IdentityFromTLS only reads
// cs.VerifiedChains[0][0], so a hand-assembled ConnectionState exercises
// the derivation without a live handshake.
func leaf(t *testing.T, uris []*url.URL, cn string) *tls.ConnectionState {
	t.Helper()
	return &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{{
			Subject:      pkix.Name{CommonName: cn},
			URIs:         uris,
			SerialNumber: big.NewInt(1),
			NotAfter:     time.Now().Add(time.Hour),
		}}},
	}
}

func TestIdentityFromTLSURISANPreferred(t *testing.T) {
	u, _ := url.Parse("spiffe://cluster/ns/_default/sa/gateway")
	id, ok := IdentityFromTLS(leaf(t, []*url.URL{u}, "not-the-principal"))
	if !ok || id != "spiffe://cluster/ns/_default/sa/gateway" {
		t.Fatalf("got %q,%v want the URI SAN", id, ok)
	}
}

func TestIdentityFromTLSFirstURISANWins(t *testing.T) {
	a, _ := url.Parse("spiffe://cluster/sa/gateway")
	b, _ := url.Parse("spiffe://cluster/sa/other")
	id, ok := IdentityFromTLS(leaf(t, []*url.URL{a, b}, "cn"))
	if !ok || id != "spiffe://cluster/sa/gateway" {
		t.Fatalf("got %q,%v want the FIRST URI SAN", id, ok)
	}
}

func TestIdentityFromTSLCNFallback(t *testing.T) {
	id, ok := IdentityFromTLS(leaf(t, nil, "sa/gateway"))
	if !ok || id != "sa/gateway" {
		t.Fatalf("got %q,%v want the CN", id, ok)
	}
}

func TestIdentityFromTLSNoDualPath(t *testing.T) {
	// Ruling (e): a non-allowlisted URI SAN is the principal even when the
	// CN matches — byte-exact, no fallback chain.
	u, _ := url.Parse("spiffe://cluster/sa/attacker")
	id, ok := IdentityFromTLS(leaf(t, []*url.URL{u}, "sa/gateway"))
	if !ok || id != "spiffe://cluster/sa/attacker" {
		t.Fatalf("got %q,%v want the URI SAN over the CN", id, ok)
	}
}

func TestIdentityFromTLSRefuses(t *testing.T) {
	if _, ok := IdentityFromTLS(nil); ok {
		t.Fatal("nil ConnectionState must not extract")
	}
	if _, ok := IdentityFromTLS(&tls.ConnectionState{}); ok {
		t.Fatal("no verified chain must not extract")
	}
	if _, ok := IdentityFromTLS(leaf(t, nil, "")); ok {
		t.Fatal("empty CN with no URI SAN must not extract")
	}
}

func TestExtractIdentityStashesAndSkipsCertLess(t *testing.T) {
	var got string
	var ok bool
	h := ExtractIdentity(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok = FromContext(r.Context())
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptestRequest(leaf(t, nil, "sa/gateway")))
	if !ok || got != "sa/gateway" {
		t.Fatalf("got %q,%v want the stashed principal", got, ok)
	}
	h.ServeHTTP(httptest.NewRecorder(), httptestRequest(nil))
	if ok {
		t.Fatal("cert-less request must carry no identity")
	}
}

func TestFromContextEmptyContext(t *testing.T) {
	if _, ok := FromContext(context.Background()); ok {
		t.Fatal("background context must carry no identity")
	}
}

func httptestRequest(cs *tls.ConnectionState) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/weftplane.gate.v1.RuntimePolicyService/Get", nil)
	r.TLS = cs
	return r
}
