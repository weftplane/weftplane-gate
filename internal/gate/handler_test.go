package gate

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHealthEndpoints(t *testing.T) {
	srv := httptest.NewServer(NewHandler())
	defer srv.Close()

	for _, path := range []string{"/healthz", "/readyz"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: status = %d, want %d", path, resp.StatusCode, http.StatusOK)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("GET %s: read body: %v", path, err)
		}
		if string(body) != "ok" {
			t.Errorf("GET %s: body = %q, want %q", path, string(body), "ok")
		}
	}
}

func TestUnknownPathNotFound(t *testing.T) {
	srv := httptest.NewServer(NewHandler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/unknown")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /unknown: status = %d, want %d", resp.StatusCode, http.StatusNotFound)
	}
}

func TestReadinessChecks(t *testing.T) {
	deadlineSeen := make(chan bool, 1)
	h := NewHandler(
		WithMetrics(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("metric 1\n"))
		})),
		WithReadyTimeout(500*time.Millisecond),
		WithReadiness(
			Check{Name: "db", Check: func(ctx context.Context) error {
				_, ok := ctx.Deadline()
				deadlineSeen <- ok
				return errors.New("connection refused")
			}},
			Check{Name: "policy", Check: func(context.Context) error { return nil }},
		),
	)

	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "db: connection refused") {
		t.Fatalf("readyz = %d %q", resp.StatusCode, body)
	}
	if !<-deadlineSeen {
		t.Error("readiness check context must carry the timeout deadline")
	}

	mresp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer mresp.Body.Close()
	mbody, _ := io.ReadAll(mresp.Body)
	if mresp.StatusCode != http.StatusOK || string(mbody) != "metric 1\n" {
		t.Fatalf("metrics = %d %q", mresp.StatusCode, mbody)
	}
}
