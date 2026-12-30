// Package gate hosts the ops HTTP surface of Weftplane Gate
// (docs/design-gate.md §7.2, §9): liveness, readiness, and Prometheus
// metrics on port 8081.
package gate

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// Check is one readiness dependency: DB reachable, compiled policy set
// loaded, chain writable. Registry and Core are deliberately excluded.
type Check struct {
	Name  string
	Check func(context.Context) error
}

type config struct {
	metrics      http.Handler
	readyChecks  []Check
	readyTimeout time.Duration
}

// Option configures NewHandler.
type Option func(*config)

// WithMetrics mounts GET /metrics serving h (e.g. the metrics registry).
func WithMetrics(h http.Handler) Option {
	return func(c *config) { c.metrics = h }
}

// WithReadiness replaces the default always-ok readiness with checks; every
// check must pass for /readyz to return 200.
func WithReadiness(checks ...Check) Option {
	return func(c *config) { c.readyChecks = checks }
}

// WithReadyTimeout bounds the whole readiness check set (default 2s).
func WithReadyTimeout(d time.Duration) Option {
	return func(c *config) { c.readyTimeout = d }
}

// NewHandler builds the ops mux. With no options it preserves the original
// always-ready behavior (/healthz and /readyz return "ok").
func NewHandler(opts ...Option) http.Handler {
	cfg := &config{readyTimeout: 2 * time.Second}
	for _, opt := range opts {
		opt(cfg)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleOK)
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		handleReady(w, r, cfg.readyChecks, cfg.readyTimeout)
	})
	if cfg.metrics != nil {
		mux.Handle("GET /metrics", cfg.metrics)
	}
	return mux
}

func handleOK(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok"))
}

func handleReady(w http.ResponseWriter, r *http.Request, checks []Check, timeout time.Duration) {
	if len(checks) == 0 {
		handleOK(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	var failures []string
	for _, c := range checks {
		if c.Check == nil {
			continue
		}
		if err := c.Check(ctx); err != nil {
			failures = append(failures, c.Name+": "+err.Error())
		}
	}
	if len(failures) > 0 {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready: " + strings.Join(failures, "; ")))
		return
	}
	handleOK(w, r)
}
