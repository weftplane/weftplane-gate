package admission

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestWithHealthzLivenessAndPassthrough pins the admission-surface liveness
// mount: GET /healthz serves 200 without reaching the admission handler
// (Core's §7.9 policy-watch probe and the cert-less kube liveness probe
// depend on it), and every other route passes through unchanged.
func TestWithHealthzLivenessAndPassthrough(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(WithHealthz(next))
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz = %d, want 200", resp.StatusCode)
	}
	buf := make([]byte, 8)
	n, _ := resp.Body.Read(buf)
	if strings.TrimSpace(string(buf[:n])) != "ok" {
		t.Errorf("healthz body = %q, want ok", string(buf[:n]))
	}
	if called {
		t.Error("healthz must not reach the admission handler")
	}

	called = false
	resp2, err := http.Post(srv.URL+"/v1/eval", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if !called {
		t.Error("/v1/eval must pass through to the admission handler")
	}
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("/v1/eval status = %d, want the stubbed 200", resp2.StatusCode)
	}
}
