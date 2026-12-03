// Package gate hosts the health/readiness HTTP surface of Weftplane Gate
// (docs/design-gate.md §9).
package gate

import "net/http"

// NewHandler returns the skeleton HTTP surface.
func NewHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleOK)
	mux.HandleFunc("GET /readyz", handleOK)
	return mux
}

func handleOK(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok"))
}
