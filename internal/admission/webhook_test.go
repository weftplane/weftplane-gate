package admission

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebhookHandlerOnlyServesAdmission(t *testing.T) {
	g, _, _, _ := testGate(t)
	srv := httptest.NewServer(WebhookHandler(g))
	t.Cleanup(srv.Close)

	resp, err := http.Post(srv.URL+"/admission", "application/json", bytes.NewReader(admissionBody("alice")))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /admission status = %d, want 200", resp.StatusCode)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodGet, "/healthz"},
		{http.MethodPost, "/v1/eval"},
		{http.MethodGet, "/admission"},
	} {
		req, err := http.NewRequest(tc.method, srv.URL+tc.path, bytes.NewReader([]byte("{}")))
		if err != nil {
			t.Fatal(err)
		}
		r2, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r2.Body.Close()
		if r2.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s status = %d, want 404", tc.method, tc.path, r2.StatusCode)
		}
	}
}

// TestWebhookHandlerTLSNoClientCert pins the dedicated webhook listener's
// serving posture: HTTPS without client-certificate verification — the
// kube-apiserver authenticates via the VWC caBundle, not a client cert.
func TestWebhookHandlerTLSNoClientCert(t *testing.T) {
	g, _, _, _ := testGate(t)
	srv := httptest.NewTLSServer(WebhookHandler(g))
	t.Cleanup(srv.Close)

	resp, err := srv.Client().Post(srv.URL+"/admission", "application/json", bytes.NewReader(admissionBody("alice")))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /admission over TLS status = %d, want 200", resp.StatusCode)
	}
	var env admissionEnvelope
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	if env.Response == nil || !env.Response.Allowed {
		t.Fatalf("webhook TLS response = %+v, want allowed", env.Response)
	}
}

// admissionBodyPadded returns a valid AdmissionReview padded with a top-level
// unknown field to exactly total bytes (the decoder ignores unknown fields,
// and the padding sits outside the evaluated object).
func admissionBodyPadded(t *testing.T, total int) []byte {
	t.Helper()
	base := admissionBody("alice")
	const field = `,"padding":""`
	pad := total - len(base) - len(field)
	if pad < 0 {
		t.Fatalf("requested body %d bytes is smaller than the base review (%d)", total, len(base))
	}
	var b bytes.Buffer
	b.Write(base[:len(base)-1]) // strip closing brace
	b.WriteString(`,"padding":"`)
	b.Write(bytes.Repeat([]byte("x"), pad))
	b.WriteString(`"}`)
	if b.Len() != total {
		t.Fatalf("padded body length = %d, want %d", b.Len(), total)
	}
	return b.Bytes()
}

func TestAdmissionBodyLimit(t *testing.T) {
	under := admissionBodyPadded(t, maxAdmissionBodyBytes-1024)
	over := admissionBodyPadded(t, maxAdmissionBodyBytes+1)

	handlers := []struct {
		name string
		h    func(*Gate) http.Handler
	}{
		{"9443 Handler", func(g *Gate) http.Handler { return Handler(g) }},
		{"9444 WebhookHandler", func(g *Gate) http.Handler { return WebhookHandler(g) }},
	}
	for _, tc := range handlers {
		t.Run(tc.name, func(t *testing.T) {
			g, store, _, _ := testGate(t)
			srv := httptest.NewServer(tc.h(g))
			t.Cleanup(srv.Close)

			resp, err := http.Post(srv.URL+"/admission", "application/json", bytes.NewReader(under))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("under-limit status = %d, want 200", resp.StatusCode)
			}
			var env admissionEnvelope
			if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
				t.Fatal(err)
			}
			if env.Response == nil || !env.Response.Allowed {
				t.Fatalf("under-limit response = %+v, want allowed", env.Response)
			}
			if n := len(mustTail(t, store, 10)); n != 1 {
				t.Fatalf("under-limit decision rows = %d, want 1", n)
			}

			resp2, err := http.Post(srv.URL+"/admission", "application/json", bytes.NewReader(over))
			if err != nil {
				t.Fatal(err)
			}
			defer resp2.Body.Close()
			if resp2.StatusCode != http.StatusOK {
				t.Fatalf("oversized HTTP status = %d, want 200 (AdmissionReview denial)", resp2.StatusCode)
			}
			var deniedEnv admissionEnvelope
			if err := json.NewDecoder(resp2.Body).Decode(&deniedEnv); err != nil {
				t.Fatal(err)
			}
			if deniedEnv.Response == nil || deniedEnv.Response.Allowed {
				t.Fatalf("oversized response = %+v, want denied", deniedEnv.Response)
			}
			if deniedEnv.Response.Status == nil || deniedEnv.Response.Status.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("oversized status = %+v, want code 413", deniedEnv.Response.Status)
			}
			if !strings.Contains(deniedEnv.Response.Status.Message, "admission request body exceeds 4 MiB limit") {
				t.Fatalf("oversized message = %q", deniedEnv.Response.Status.Message)
			}
			if n := len(mustTail(t, store, 10)); n != 1 {
				t.Fatalf("oversized body must not record a decision row, got %d", n)
			}
		})
	}
}

// TestCertlessAdmissionClosedWhenDedicatedWebhookActive pins the 9443
// hardening: with the dedicated webhook TLS listener active, cert-less POST
// /admission on 9443 is refused (401) and never served; /healthz and
// verified mTLS peers keep working (the authenticated 9443 path remains as
// defense-in-depth).
func TestCertlessAdmissionClosedWhenDedicatedWebhookActive(t *testing.T) {
	g, store, _, _ := testGate(t)
	h := WithHealthz(RequireVerifiedPeer(Handler(g), WithDedicatedWebhook(true)))

	req := httptest.NewRequest(http.MethodPost, "/admission", bytes.NewReader(admissionBody("alice")))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("cert-less /admission on 9443 = %d, want 401", rec.Code)
	}
	if n := len(mustTail(t, store, 10)); n != 0 {
		t.Fatalf("refused cert-less admission must record nothing, got %d rows", n)
	}

	health := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, health)
	if rec.Code != http.StatusOK {
		t.Fatalf("cert-less /healthz = %d, want 200", rec.Code)
	}

	verified := httptest.NewRequest(http.MethodPost, "/admission", bytes.NewReader(admissionBody("alice")))
	verified.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{
		Subject: pkix.Name{CommonName: "sa/core"},
	}}}}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verified)
	if rec.Code != http.StatusOK {
		t.Fatalf("verified-peer /admission on 9443 = %d, want 200", rec.Code)
	}
	var env admissionEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Response == nil || !env.Response.Allowed {
		t.Fatalf("verified-peer /admission response = %+v, want allowed", env.Response)
	}
	if n := len(mustTail(t, store, 10)); n != 1 {
		t.Fatalf("verified-peer admission rows = %d, want 1", n)
	}
}

// TestCertlessAdmissionPreservedWithoutDedicatedWebhook pins legacy mode:
// with no dedicated webhook TLS listener the cert-less /admission path on
// 9443 stays reachable, as existing deployments and tests rely on.
func TestCertlessAdmissionPreservedWithoutDedicatedWebhook(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []PeerOption
	}{
		{"no option", nil},
		{"explicitly inactive", []PeerOption{WithDedicatedWebhook(false)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, _, _, _ := testGate(t)
			h := WithHealthz(RequireVerifiedPeer(Handler(g), tc.opts...))

			req := httptest.NewRequest(http.MethodPost, "/admission", bytes.NewReader(admissionBody("alice")))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("cert-less /admission legacy = %d, want 200", rec.Code)
			}
			var env admissionEnvelope
			if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
				t.Fatal(err)
			}
			if env.Response == nil || !env.Response.Allowed {
				t.Fatalf("legacy cert-less /admission response = %+v, want allowed", env.Response)
			}

			eval := httptest.NewRequest(http.MethodGet, "/v1/audit/tail", nil)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, eval)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("cert-less audit read = %d, want 401", rec.Code)
			}
		})
	}
}
