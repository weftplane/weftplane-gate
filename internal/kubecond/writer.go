// Package kubecond stamps the §6.4 PolicyCompliant condition on Gate's
// matched kinds, in-cluster, with a hand-rolled REST client (no client-go
// — the writer speaks only to the three CRs it owns).
//
// Condition vocabulary (design-gate matrix, pinned): ParkSubject writes
// False/ApprovalPending after a require-approval bind; the quorum decide
// flips True/Approved (satisfied) or False/ApprovalDenied (deny-quorum);
// the sweep re-stamps False/ApprovalExpired; and every plain enforcing
// allow stamps True/PolicyAllowed — the §4.11 matrix's positive signal the
// operator renders on.
//
// Writes are RMW-Update (GET → splice → status-subresource PUT) because
// the operator CRDs carry no atomic condition list (no SSA): on conflict
// the RMW re-GETs and re-applies the upsert — never a blind retry of a
// stale splice. The satisfied flip requires BOTH digest checks: the
// decide's field-6 spec digest == the bind digest (RecordDecision guard)
// AND the live-CR GET spec digest == the bind digest — a mismatch logs
// and stays parked.
package kubecond

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/weftplane/weftplane-gate/internal/audit"
)

const (
	// APIGroup/APIVersion are the operator's CRD group for the matched kinds.
	APIGroup   = "agents.weftplane.io"
	APIVersion = "v1alpha1"

	// ConditionType is the §6.4 condition key core's resume path observes.
	ConditionType = "PolicyCompliant"

	// Reason strings are the pinned vocabulary. Approved is the satisfied
	// flip; PolicyAllowed is the plain-allow stamp (the operator renders
	// only on PolicyCompliant=True, so an enforcing allow must carry it).
	ReasonPending  = "ApprovalPending"
	ReasonApproved = "Approved"
	ReasonDenied   = "ApprovalDenied"
	ReasonExpired  = "ApprovalExpired"
	ReasonAllowed  = "PolicyAllowed"

	tokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	caFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// kindPlurals maps the matched kinds (§5.1) to their CRD plurals. An
// unmapped kind refuses before any HTTP call — the writer never guesses.
var kindPlurals = map[string]string{
	"AgentRelease":    "agentreleases",
	"AgentDefinition": "agentdefinitions",
	"MCPArtifact":     "mcpartifacts",
}

// Writer stamps PolicyCompliant conditions on the operator CRs.
type Writer struct {
	base   string
	token  string
	client *http.Client
	now    func() time.Time
	log    *slog.Logger

	createAttempts   int
	conflictAttempts int
	retryWait        time.Duration
	lastLagNanos     atomic.Int64
}

// LastLagSeconds reports the latency of the most recently landed condition
// stamp write (GET → status PUT, including bounded retries) for
// gate_condition_write_lag_seconds; zero before the first successful write.
// It is stamp-write latency, not end-to-end decision-to-condition lag.
func (w *Writer) LastLagSeconds() float64 {
	return float64(w.lastLagNanos.Load()) / float64(time.Second)
}

// New points the writer at an API server. caPEM may be empty only when the
// endpoint is plain HTTP (tests).
func New(base, token string, caPEM []byte) (*Writer, error) {
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("service-account CA bundle carries no PEM certificates")
		}
		tlsConf.RootCAs = pool
	}
	return newWriter(base, token, &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsConf},
	}), nil
}

// InCluster builds the writer from pod service-account credentials.
func InCluster() (*Writer, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT_HTTPS")
	if host == "" || port == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST/PORT_HTTPS unset: not running in-cluster")
	}
	token, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("service-account token: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("service-account CA: %w", err)
	}
	return New("https://"+net.JoinHostPort(host, port), strings.TrimSpace(string(token)), caPEM)
}

func newWriter(base, token string, hc *http.Client) *Writer {
	return &Writer{
		base:             strings.TrimRight(base, "/"),
		token:            token,
		client:           hc,
		now:              time.Now,
		log:              slog.Default(),
		createAttempts:   5,
		conflictAttempts: 5,
		retryWait:        250 * time.Millisecond,
	}
}

// stampOp is one condition write. bindDigest non-empty engages the
// live-spec guard: the stamp only applies when the live CR's spec still
// hashes to it.
type stampOp struct {
	kind, ns, name string
	want           Condition
	bindDigest     string
}

// Condition is the metav1.Condition-shaped intent. lastTransitionTime and
// observedGeneration are filled by the splice from the live object — the
// caller supplies only status/reason/message.
type Condition struct {
	Type    string
	Status  string
	Reason  string
	Message string
}

// ParkAsync stamps ApprovalPending off the request path (conditions
// are written post-admission, never during). Failures log —
// the approval record stays the fail-closed truth.
func (w *Writer) ParkAsync(kind, ns, name, approvalID string, ruleIDs []string) {
	w.async(stampOp{kind: kind, ns: ns, name: name, want: Condition{
		Type: ConditionType, Status: "False", Reason: ReasonPending,
		Message: conditionMessage(approvalID, "pending", ruleIDs),
	}})
}

// SatisfiedAsync stamps the satisfied flip after a quorum decide, guarded
// by the live-spec digest check.
func (w *Writer) SatisfiedAsync(kind, ns, name, bindDigest, approvalID string, ruleIDs []string) {
	w.async(stampOp{kind: kind, ns: ns, name: name, bindDigest: bindDigest, want: Condition{
		Type: ConditionType, Status: "True", Reason: ReasonApproved,
		Message: conditionMessage(approvalID, "approved", ruleIDs),
	}})
}

// DeniedAsync stamps the deny-quorum flip.
func (w *Writer) DeniedAsync(kind, ns, name, approvalID string, ruleIDs []string) {
	w.async(stampOp{kind: kind, ns: ns, name: name, want: Condition{
		Type: ConditionType, Status: "False", Reason: ReasonDenied,
		Message: conditionMessage(approvalID, "denied", ruleIDs),
	}})
}

// ExpiredAsync stamps the sweep's expiry re-stamp.
func (w *Writer) ExpiredAsync(kind, ns, name, approvalID string, ruleIDs []string) {
	w.async(stampOp{kind: kind, ns: ns, name: name, want: Condition{
		Type: ConditionType, Status: "False", Reason: ReasonExpired,
		Message: conditionMessage(approvalID, "expired", ruleIDs),
	}})
}

// AllowedAsync stamps the plain enforcing allow (§4.11 matrix). No bind
// digest: an allow carries no approval, and the upsert is what flips a
// previously-parked CR whose re-admission now allows. Advisory evals stamp
// nothing — the caller guards.
func (w *Writer) AllowedAsync(kind, ns, name string, ruleIDs []string) {
	w.async(stampOp{kind: kind, ns: ns, name: name, want: Condition{
		Type: ConditionType, Status: "True", Reason: ReasonAllowed,
		Message: allowedMessage(ruleIDs),
	}})
}

func allowedMessage(ruleIDs []string) string {
	if len(ruleIDs) == 0 {
		return "allowed (no rules matched)"
	}
	return "allowed by rules: " + strings.Join(ruleIDs, ", ")
}

// maxResponseBytes bounds the status read/write bodies. The apiserver's
// object ceiling is ~1.5MiB, so 2MiB covers every real CR with headroom;
// a truncated read still fails closed at decode (batch-2 LOW-4).
const maxResponseBytes = 2 << 20

// async never fails the caller: the record is the fail-closed truth and
// the condition is the fan-out (mirrors the event-forwarder posture). The
// fail-closed record is the decision row for allow stamps and the
// approval record for the park verbs — hence the noun-neutral wording.
func (w *Writer) async(op stampOp) {
	go func() {
		start := w.now()
		if err := w.stamp(op); err != nil {
			w.log.Warn("condition stamp failed; missed-stamp window (the recorded verdict remains fail-closed)",
				"kind", op.kind, "namespace", op.ns, "name", op.name, "reason", op.want.Reason, "err", err)
			return
		}
		w.lastLagNanos.Store(w.now().Sub(start).Nanoseconds())
	}()
}

func conditionMessage(approvalID, verb string, ruleIDs []string) string {
	msg := "approval " + approvalID + " " + verb
	if len(ruleIDs) > 0 {
		msg += " (rules: " + strings.Join(ruleIDs, ", ") + ")"
	}
	return msg
}

// ErrNotFound and ErrConflict are the HTTP surfaces the RMW reacts to.
var (
	ErrNotFound = errors.New("kubecond: object not found")
	ErrConflict = errors.New("kubecond: write conflict")
)

// stamp runs the bounded RMW. A 404 retries (the CREATE race: the webhook's
// ALLOW precedes the apiserver's persist); a 409 re-GETs and re-applies the
// upsert — never a blind retry of a stale splice.
func (w *Writer) stamp(op stampOp) error {
	plural, err := pluralFor(op.kind)
	if err != nil {
		return err
	}
	if err := validateSubject(op.ns, op.name); err != nil {
		return err
	}
	notFound, conflicts := 0, 0
	for {
		obj, err := w.get(plural, op.ns, op.name)
		if err != nil {
			if !errors.Is(err, ErrNotFound) {
				return err
			}
			notFound++
			if notFound > w.createAttempts {
				return fmt.Errorf("%s/%s/%s not persisted after %d attempts (CREATE race)", op.kind, op.ns, op.name, w.createAttempts)
			}
			time.Sleep(w.retryWait)
			continue
		}
		if op.bindDigest != "" {
			// The bind-digest check, re-verified on every fresh GET — including
			// after a conflict. A live spec off the bind digest stays parked.
			live, err := audit.ObjectSpecDigest(obj)
			if err != nil {
				return fmt.Errorf("live CR spec undigestable: %w", err)
			}
			if live != op.bindDigest {
				w.log.Warn("live CR spec moved off the bind digest; approval stays parked",
					"kind", op.kind, "namespace", op.ns, "name", op.name, "bindDigest", op.bindDigest, "liveDigest", live)
				return nil
			}
		}
		next, err := w.spliceCondition(obj, op.kind, op.want)
		if err != nil {
			return err
		}
		if next == nil {
			return nil // already identical — idempotent, no write
		}
		if err := w.putStatus(plural, op.ns, op.name, next); err != nil {
			if errors.Is(err, ErrConflict) {
				conflicts++
				if conflicts > w.conflictAttempts {
					return fmt.Errorf("status write conflicted %d times", w.conflictAttempts)
				}
				continue
			}
			if errors.Is(err, ErrNotFound) {
				// Deleted mid-RMW — re-GET under the same bound.
				notFound++
				if notFound > w.createAttempts {
					return fmt.Errorf("%s/%s/%s vanished mid-RMW after %d attempts", op.kind, op.ns, op.name, w.createAttempts)
				}
				time.Sleep(w.retryWait)
				continue
			}
			return err
		}
		return nil
	}
}

func pluralFor(kind string) (string, error) {
	p, ok := kindPlurals[kind]
	if !ok {
		return "", fmt.Errorf("kubecond: kind %s has no plural mapping", kind)
	}
	return p, nil
}

// RFC 1123: a label is lowercase alphanumeric with inner hyphens (≤63); a
// subdomain is dot-separated labels (≤253). Kubernetes namespaces are
// labels and these CRs' names are subdomains, so a violation means
// corrupted evaluation subjects — refused before any HTTP call instead of
// silently retargeting the request path (batch-2 LOW-3).
var (
	dnsLabelRe     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	dnsSubdomainRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

func validateSubject(ns, name string) error {
	if len(ns) > 63 || !dnsLabelRe.MatchString(ns) {
		return fmt.Errorf("kubecond: namespace %q is not a valid DNS-1123 label", ns)
	}
	if len(name) > 253 || !dnsSubdomainRe.MatchString(name) {
		return fmt.Errorf("kubecond: name %q is not a valid DNS-1123 subdomain", name)
	}
	return nil
}

func (w *Writer) get(plural, ns, name string) ([]byte, error) {
	url := fmt.Sprintf("%s/apis/%s/%s/namespaces/%s/%s/%s", w.base, APIGroup, APIVersion, ns, plural, name)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	w.auth(req)
	return w.do(req)
}

func (w *Writer) putStatus(plural, ns, name string, obj []byte) error {
	url := fmt.Sprintf("%s/apis/%s/%s/namespaces/%s/%s/%s/status", w.base, APIGroup, APIVersion, ns, plural, name)
	req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(obj))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	w.auth(req)
	_, err = w.do(req)
	return err
}

func (w *Writer) auth(req *http.Request) {
	if w.token != "" {
		req.Header.Set("Authorization", "Bearer "+w.token)
	}
	req.Header.Set("Accept", "application/json")
}

func (w *Writer) do(req *http.Request) ([]byte, error) {
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return body, nil
	case http.StatusNotFound:
		return nil, ErrNotFound
	case http.StatusConflict:
		return nil, ErrConflict
	default:
		return nil, fmt.Errorf("kubecond: %s %s: %s %s", req.Method, req.URL.Path, resp.Status, truncate(body))
	}
}

func truncate(b []byte) string {
	if len(b) > 256 {
		b = b[:256]
	}
	return string(b)
}

// spliceCondition upserts the condition into the object's status.conditions
// and returns the re-marshaled object for the status PUT — or nil when the
// condition is already identical (idempotent, no write). The decode is
// UseNumber so the round-trip is lossless for integer fields anywhere in
// the object; observedGeneration rides metadata.generation of the live
// read. Upsert semantics mirror meta.SetStatusCondition: lastTransitionTime
// moves only when Status changes; foreign conditions are preserved.
func (w *Writer) spliceCondition(obj []byte, kind string, want Condition) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(obj))
	dec.UseNumber()
	var generic map[string]any
	if err := dec.Decode(&generic); err != nil {
		return nil, fmt.Errorf("kubecond: CR is not valid JSON: %w", err)
	}
	meta, _ := generic["metadata"].(map[string]any)
	if meta == nil {
		return nil, errors.New("kubecond: CR has no metadata")
	}
	gen := int64(0)
	if g, ok := meta["generation"]; ok {
		if n, ok := g.(json.Number); ok {
			g64, err := n.Int64()
			if err != nil {
				return nil, fmt.Errorf("kubecond: metadata.generation: %w", err)
			}
			gen = g64
		}
	}

	status, _ := generic["status"].(map[string]any)
	if status == nil {
		status = map[string]any{}
	}
	conds, _ := status["conditions"].([]any)

	// AgentRelease status requires revision and appliedFleetRevision on every
	// status write (§5.6); a freshly created CR reaches the writer with an
	// empty status, so seed the missing pair from the live generation — the
	// same floor the operator's maintainRevisions writes. Other kinds prune
	// unknown status fields server-side.
	seeded := false
	if kind == "AgentRelease" {
		if _, ok := status["revision"]; !ok {
			status["revision"] = gen
			seeded = true
		}
		if _, ok := status["appliedFleetRevision"]; !ok {
			status["appliedFleetRevision"] = 0
			seeded = true
		}
	}

	now := w.now().UTC().Format(time.RFC3339)
	var found map[string]any
	for _, c := range conds {
		if cm, ok := c.(map[string]any); ok && cm["type"] == want.Type {
			found = cm
			break
		}
	}
	if found == nil {
		status["conditions"] = append(conds, map[string]any{
			"type":               want.Type,
			"status":             want.Status,
			"reason":             want.Reason,
			"message":            want.Message,
			"observedGeneration": gen,
			"lastTransitionTime": now,
		})
	} else {
		changed := seeded
		if found["status"] != want.Status {
			found["lastTransitionTime"] = now
			changed = true
		}
		if found["reason"] != want.Reason || found["message"] != want.Message {
			changed = true
		}
		if n, ok := found["observedGeneration"].(json.Number); !ok || mustInt(n) != gen {
			changed = true
		}
		if og, ok := status["observedGeneration"].(json.Number); !ok || mustInt(og) != gen {
			changed = true
		}
		if !changed {
			return nil, nil
		}
		found["status"] = want.Status
		found["reason"] = want.Reason
		found["message"] = want.Message
		found["observedGeneration"] = gen
	}
	// Some operator CRDs (AgentDefinition) REQUIRE a top-level
	// status.observedGeneration next to the conditions — without it the
	// status PUT 422s (Required value) and the stamp never lands. Set it
	// from the same generation the conditions carry: CRDs whose status
	// schema has no such field prune it server-side, so the write stays
	// generic across every kind the writer stamps.
	status["observedGeneration"] = gen
	generic["status"] = status
	out, err := json.Marshal(generic)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func mustInt(n json.Number) int64 {
	v, _ := n.Int64()
	return v
}
