// §5.10 run-lease policy resolution (RC-10 ruling, option (a),
// cluster-state-derived): the gateway's policy key for a run is the
// LEASE GENERATION — "run:<runId>", judge form "run:<runId>/grader:<gid>"
// — not the definition digest the sandbox partition is keyed by. The
// derivation rides CLUSTER STATE, never client claims: GET the run's
// SandboxRun (sbx-<runId>, the write-once CR core composes) in the
// sandbox system namespace and serve the SANDBOX document for its
// spec.definitionDigest. A missing CR, an empty digest, or any kube
// error fails closed (policy-unavailable) — a production document is
// NEVER served for a run-id key. The resolved digest is cached
// indefinitely: spec is write-once (core refuses duplicates), so one
// kube GET per run, not per infer.
package runtimepolicy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// SandboxSystemNamespace is the namespace core composes SandboxRun CRs
// into (the operator's kube.SandboxSystemNamespace).
const SandboxSystemNamespace = "weftplane-system"

// maxSandboxRunResponseBytes bounds the CR GET body. A SandboxRun carries
// the full composed definition; the API's object ceiling is ~1.5MiB.
const maxSandboxRunResponseBytes = 2 << 20

// runIDRe guards the URL path segment: a run id is a UUID (core composes
// sbx-<runId> from the studio's UUIDv7 ids). The request comes from an
// allowlisted gateway, but the URL is built from the claim — a corrupted
// or malicious value must not reach the API server as a path.
var runIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// runIDOfKey parses a lease-generation policy key. Only the generation
// form is special: "run:<runId>" and its judge variant
// "run:<runId>/grader:<gid>" (the suffix rides the SAME document). A
// digest-shaped key is not a run key. The grader suffix — present or
// empty — strips to the same runId, so both lease shapes of one run
// share the cache entry and the same document.
func runIDOfKey(key string) (string, bool) {
	if !strings.HasPrefix(key, "run:") {
		return "", false
	}
	id := strings.TrimPrefix(key, "run:")
	if i := strings.IndexByte(id, '/'); i >= 0 {
		id = id[:i]
	}
	if !runIDRe.MatchString(id) {
		return "", false
	}
	return id, true
}

// SandboxRuns reads the definition digest off a run's SandboxRun CR.
type SandboxRuns struct {
	base   string
	token  string
	client *http.Client
}

// NewSandboxRuns builds the reader against the API server.
func NewSandboxRuns(base, token string, caPEM []byte) (*SandboxRuns, error) {
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("service-account CA bundle carries no PEM certificates")
		}
		tlsConf.RootCAs = pool
	}
	return &SandboxRuns{
		base:   strings.TrimRight(base, "/"),
		token:  token,
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConf}},
	}, nil
}

// InClusterSandboxRuns builds the reader from pod service-account
// credentials.
func InClusterSandboxRuns() (*SandboxRuns, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT_HTTPS")
	if host == "" || port == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST/PORT_HTTPS unset: not running in-cluster")
	}
	token, err := os.ReadFile(filepath.Join("/var/run/secrets/kubernetes.io/serviceaccount", "token"))
	if err != nil {
		return nil, fmt.Errorf("service-account token: %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join("/var/run/secrets/kubernetes.io/serviceaccount", "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("service-account CA bundle: %w", err)
	}
	return NewSandboxRuns("https://"+net.JoinHostPort(host, port), strings.TrimSpace(string(token)), caPEM)
}

// DefinitionDigest GETs the run's SandboxRun and returns its
// spec.definitionDigest. An absent CR, an empty digest, and any
// transport/decode failure error — the caller fails closed.
func (s *SandboxRuns) DefinitionDigest(ctx context.Context, runID string) (string, error) {
	if !runIDRe.MatchString(runID) {
		return "", fmt.Errorf("runtimepolicy: run id %q is not a UUID", runID)
	}
	url := fmt.Sprintf("%s/apis/agents.weftplane.io/v1alpha1/namespaces/%s/sandboxruns/sbx-%s",
		s.base, SandboxSystemNamespace, runID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("sandboxrun sbx-%s: status %d", runID, resp.StatusCode)
	}
	var parsed struct {
		Spec struct {
			DefinitionDigest string `json:"definitionDigest"`
		} `json:"spec"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxSandboxRunResponseBytes)).Decode(&parsed); err != nil {
		return "", fmt.Errorf("sandboxrun sbx-%s decode: %w", runID, err)
	}
	if parsed.Spec.DefinitionDigest == "" {
		return "", fmt.Errorf("sandboxrun sbx-%s carries no spec.definitionDigest", runID)
	}
	return parsed.Spec.DefinitionDigest, nil
}

// RunLeaseDocs wraps the compiled map with run-lease resolution. It is a
// Source: digest-shaped keys pass through untouched; run-generation keys
// resolve through the cluster and are served from the SANDBOX partition
// only — a digest a production release also pins can therefore never
// hand the production document to a run.
type RunLeaseDocs struct {
	inner *Map
	runs  *SandboxRuns
	log   Logger

	mu    sync.RWMutex
	cache map[string]string
}

// Logger is the narrow logging seam (avoid importing slog here only to
// swap it in tests); nil disables logging.
type Logger interface {
	Warn(msg string, args ...any)
}

// NewRunLeaseDocs wraps inner. runs may be nil (not in-cluster): then
// every run-generation key fails closed.
func NewRunLeaseDocs(inner *Map, runs *SandboxRuns, log Logger) *RunLeaseDocs {
	if log == nil {
		log = nopLogger{}
	}
	return &RunLeaseDocs{inner: inner, runs: runs, log: log, cache: map[string]string{}}
}

type nopLogger struct{}

func (nopLogger) Warn(string, ...any) {}

// Get serves the compiled document for the policy key. Run-generation
// keys resolve to the run's definition digest (cached) and serve the
// sandbox partition; everything else is the map's own lookup.
func (s *RunLeaseDocs) Get(ctx context.Context, key string) ([]byte, error) {
	runID, isRun := runIDOfKey(key)
	if !isRun {
		return s.inner.Get(ctx, key)
	}
	digest, ok := s.cached(runID)
	if !ok {
		if s.runs == nil {
			return nil, ErrNotFound
		}
		d, err := s.runs.DefinitionDigest(ctx, runID)
		if err != nil {
			s.log.Warn("runtimepolicy: run-lease resolution failed; policy-unavailable", "runId", runID, "err", err)
			return nil, ErrNotFound
		}
		s.remember(runID, d)
		digest = d
	}
	doc, err := s.inner.GetSandbox(digest)
	if err != nil {
		// The run resolved but no sandbox document is compiled for its
		// definition (not yet admitted, or production has claimed the
		// digest and shadowed it out). Never fall through to production.
		s.log.Warn("runtimepolicy: no sandbox document for the run's definition; policy-unavailable",
			"runId", runID, "digest", digest)
		return nil, ErrNotFound
	}
	bound, err := bindDocToRunKey(doc, digest, key)
	if err != nil {
		s.log.Warn("runtimepolicy: sandbox document re-bind failed; policy-unavailable", "runId", runID, "err", err)
		return nil, ErrNotFound
	}
	return bound, nil
}

// bindDocToRunKey re-binds the served document to the REQUESTED policy
// key. The compiled sandbox doc embeds the definition digest as its
// releaseDigest — the partition's own key — but the gateway consumes the
// response through policyrpclient/policy.Cache, which re-validate the
// document against the REQUESTED digest, and for a run lease that is the
// lease generation ("run:<runId>", judge form with the /grader suffix),
// never the sha256. The content is digest-derived and untouched; only the
// binding field moves, and only after verifying the served doc is the
// resolved digest's own compile (a foreign embedded digest refuses).
func bindDocToRunKey(doc []byte, digest, key string) ([]byte, error) {
	var parsed map[string]any
	if err := json.Unmarshal(doc, &parsed); err != nil {
		return nil, fmt.Errorf("runtimepolicy: sandbox doc is not a JSON object: %w", err)
	}
	if embedded, _ := parsed["releaseDigest"].(string); embedded != digest {
		return nil, fmt.Errorf("runtimepolicy: sandbox doc binds %q, want the resolved digest %q", embedded, digest)
	}
	parsed["releaseDigest"] = key
	out, err := json.Marshal(parsed)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *RunLeaseDocs) cached(runID string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.cache[runID]
	return d, ok
}

func (s *RunLeaseDocs) remember(runID, digest string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cache[runID] = digest
}
