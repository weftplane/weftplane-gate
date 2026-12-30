package metrics

import (
	"bytes"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGateMetricsExposition(t *testing.T) {
	g := NewGate()
	g.SetEnforced(false)
	g.RecordDecision("deny", "deploy-admission", []string{"gate.signing.require-cosign"}, "policy-deny")
	g.RecordDecision("allow", "publish", nil, "approved")
	g.ObserveAdmission(150 * time.Millisecond)
	g.SetInputStaleness("registry", 4)
	g.SetInputStaleness("quota", -2)
	g.SetPublishStateCacheHitRatio(0.75)
	g.IncVerificationFailure()
	g.IncPolicyCompileError()
	g.SetPolicyActiveSetHash("sha256:abc")
	g.SetPolicyActiveSetHash("sha256:def")
	g.Registry().GaugeFunc("gate_approval_pending_count", "Pending approval requests.", func() float64 { return 3 })
	g.Registry().GaugeFunc("gate_error_probe", "Error probe.", func() float64 { return math.NaN() })

	var buf bytes.Buffer
	if err := g.Render(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`gate_admission_decisions_total{decision="deny",eval_point="deploy-admission",reason="policy-deny",rule_id="gate.signing.require-cosign"} 1`,
		`gate_admission_decisions_total{decision="allow",eval_point="publish",reason="approved",rule_id=""} 1`,
		`gate_admission_duration_seconds_count 1`,
		`gate_admission_duration_seconds_sum 0.15`,
		`gate_input_staleness_seconds{source="registry"} 4`,
		`gate_input_staleness_seconds{source="quota"} 0`,
		`gate_publish_state_cache_hit_ratio 0.75`,
		`gate_audit_verification_failures_total 1`,
		`gate_policy_compile_errors_total 1`,
		`gate_rego_eval_errors_total 0`,
		`gate_enforced 0`,
		`gate_policy_active_set_hash{hash="sha256:def"} 1`,
		`gate_approval_pending_count 3`,
		`gate_error_probe NaN`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics output missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "sha256:abc") {
		t.Errorf("superseded policy hash series must be deleted, not zeroed:\n%s", out)
	}
}

func TestHistogramBucketsAreCumulative(t *testing.T) {
	r := NewRegistry()
	h := r.Histogram("lat", "Latency.", nil, []float64{0.1, 0.5, 1})
	h.Observe(0.05)
	h.Observe(0.25)
	h.Observe(2)

	var buf bytes.Buffer
	if err := r.Write(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`lat_bucket{le="0.1"} 1`,
		`lat_bucket{le="0.5"} 2`,
		`lat_bucket{le="1"} 2`,
		`lat_bucket{le="+Inf"} 3`,
		`lat_count 3`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("histogram output missing %q\n%s", want, out)
		}
	}
}

func TestLabelEscapingAndHandler(t *testing.T) {
	r := NewRegistry()
	r.Counter("c", "help \"quoted\"", map[string]string{"rule": "a\"b\\c\nd"}).Add(2)
	h := r.Handler()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Errorf("content-type = %q", ct)
	}
	out := rec.Body.String()
	if !strings.Contains(out, `c{rule="a\"b\\c\nd"} 2`) {
		t.Errorf("escaped label missing:\n%s", out)
	}
	if !strings.Contains(out, `# HELP c help "quoted"`) {
		t.Errorf("help line not escaped:\n%s", out)
	}
}
