package admission

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/weftplane/weftplane-gate/internal/gatev1"
	"github.com/weftplane/weftplane-gate/internal/gatev1/gatev1connect"
	"github.com/weftplane/weftplane-gate/internal/runtimepolicy"
)

// The wire pin for RuntimePolicy authn (§5.9): a real mTLS
// handshake through the 9443 stack — RequireVerifiedPeer wrapper, peer
// extraction, handler-level allowlist — with a test CA and per-case
// client leaves. Allowlisted principals reach the source; every other
// identity (including a cert whose CN matches but whose URI SAN does not)
// is PermissionDenied, and cert-less callers never pass the wrapper.

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testCA(t *testing.T) (*x509.CertPool, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := mustKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "wp-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool, ca, key
}

func testLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, uris []*url.URL, dns []string, ips []net.IP, server bool) tls.Certificate {
	t.Helper()
	eku := x509.ExtKeyUsageClientAuth
	if server {
		eku = x509.ExtKeyUsageServerAuth
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		URIs:         uris,
		DNSNames:     dns,
		IPAddresses:  ips,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
	}
	key := mustKey(t)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// hitSource serves a fixed document so the wire pin also asserts the
// wrapper shape end-to-end.
type hitSource struct{}

var wireDoc = []byte(`{"schema":"wfpolicy/v1","releaseDigest":"sha256:pin"}`)

func (hitSource) Get(context.Context, string) ([]byte, error) { return wireDoc, nil }

func TestRuntimePolicyWireAuthn(t *testing.T) {
	g := &Gate{}
	pool, ca, caKey := testCA(t)
	// The allowlist carries the principal FORMATS the extraction yields:
	// a full URI SAN and a bare CN, both matched byte-exactly.
	rp := runtimepolicy.NewServer(hitSource{}, []string{
		"spiffe://cluster/ns/_default/sa/gateway", "sa/gateway"}, nil)

	srv := httptest.NewUnstartedServer(RequireVerifiedPeer(Handler(g, rp)))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{testLeaf(t, ca, caKey, "gate", nil,
			[]string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, true)},
		ClientCAs:  pool,
		ClientAuth: tls.VerifyClientCertIfGiven,
		MinVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	client := func(leaf tls.Certificate) gatev1connect.RuntimePolicyServiceClient {
		tr := &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: pool, Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12,
		}}
		return gatev1connect.NewRuntimePolicyServiceClient(&http.Client{Transport: tr}, srv.URL)
	}
	get := func(c gatev1connect.RuntimePolicyServiceClient) error {
		_, err := c.Get(context.Background(),
			connect.NewRequest(&gatev1.RuntimePolicyGetRequest{ReleaseDigest: "sha256:pin"}))
		return err
	}

	uriSan, _ := url.Parse("spiffe://cluster/ns/_default/sa/gateway")
	attacker, _ := url.Parse("spiffe://cluster/ns/_default/sa/attacker")

	t.Run("uri-san allowlisted serves the wrapper", func(t *testing.T) {
		res, err := client(testLeaf(t, ca, caKey, "ignored", []*url.URL{uriSan}, nil, nil, false)).
			Get(context.Background(), connect.NewRequest(&gatev1.RuntimePolicyGetRequest{ReleaseDigest: "sha256:pin"}))
		if err != nil {
			t.Fatal(err)
		}
		if res.Msg.GetSchema() != runtimepolicy.Schema || string(res.Msg.GetDocument()) != string(wireDoc) {
			t.Fatalf("schema %q doc %q", res.Msg.GetSchema(), res.Msg.GetDocument())
		}
	})
	t.Run("cn-only leaf allowed", func(t *testing.T) {
		if err := get(client(testLeaf(t, ca, caKey, "sa/gateway", nil, nil, nil, false))); err != nil {
			t.Fatalf("CN fallback must be allowed: %v", err)
		}
	})
	t.Run("uri-san over matching cn, no dual path", func(t *testing.T) {
		err := get(client(testLeaf(t, ca, caKey, "sa/gateway", []*url.URL{attacker}, nil, nil, false)))
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("got %v want PermissionDenied", err)
		}
	})
	t.Run("non-allowlisted principal refused", func(t *testing.T) {
		err := get(client(testLeaf(t, ca, caKey, "sa/other", nil, nil, nil, false)))
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("got %v want PermissionDenied", err)
		}
	})
	t.Run("cert-less caller refused at the wrapper", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost,
			srv.URL+"/weftplane.gate.v1.RuntimePolicyService/Get", nil)
		resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: pool, MinVersion: tls.VersionTLS12,
		}}}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("got %d want 401", resp.StatusCode)
		}
	})
}

func TestRuntimePolicyUnmountedWithoutServer(t *testing.T) {
	srv := httptest.NewServer(Handler(&Gate{}))
	t.Cleanup(srv.Close)
	req, _ := http.NewRequest(http.MethodPost,
		srv.URL+"/weftplane.gate.v1.RuntimePolicyService/Get", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("got %d want 404 (route absent)", resp.StatusCode)
	}
}
