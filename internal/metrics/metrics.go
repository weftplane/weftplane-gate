// Package metrics is Gate's minimal Prometheus text-exposition surface
// (docs/design-gate.md §9): counters, gauges, histograms, and scrape-time
// gauge functions, with no external dependency.
package metrics

import (
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultDurationBuckets is the admission-duration histogram boundary set
// (seconds), spanning the 500 ms warm SLO through the 10 s VWC timeout.
var DefaultDurationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// Registry collects metric families and renders the text exposition format
// (version 0.0.4).
type Registry struct {
	mu         sync.Mutex
	families   map[string]*family
	order      []string
	gaugeFuncs []gaugeFunc
}

type metricKind int

const (
	kindCounter metricKind = iota
	kindGauge
	kindHistogram
)

type family struct {
	name   string
	help   string
	kind   metricKind
	series map[string]*series
}

type series struct {
	labels  map[string]string
	value   float64
	buckets []float64
	counts  []uint64
	sum     float64
	count   uint64
}

type gaugeFunc struct {
	name  string
	help  string
	fn    func() float64
	value float64
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{families: map[string]*family{}}
}

func (r *Registry) familyLocked(name, help string, kind metricKind) *family {
	f, ok := r.families[name]
	if !ok {
		f = &family{name: name, help: help, kind: kind, series: map[string]*series{}}
		r.families[name] = f
		r.order = append(r.order, name)
	}
	return f
}

func (r *Registry) seriesLocked(f *family, labels map[string]string, buckets []float64) *series {
	key := labelsKey(labels)
	if s, ok := f.series[key]; ok {
		return s
	}
	cp := make(map[string]string, len(labels))
	for k, v := range labels {
		cp[k] = v
	}
	s := &series{labels: cp}
	if f.kind == kindHistogram {
		s.buckets = append([]float64(nil), buckets...)
		s.counts = make([]uint64, len(buckets)+1)
	}
	f.series[key] = s
	return s
}

// Counter returns (creating on first use) a counter series.
func (r *Registry) Counter(name, help string, labels map[string]string) *Counter {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.familyLocked(name, help, kindCounter)
	return &Counter{r: r, s: r.seriesLocked(f, labels, nil)}
}

// Gauge returns (creating on first use) a gauge series.
func (r *Registry) Gauge(name, help string, labels map[string]string) *Gauge {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.familyLocked(name, help, kindGauge)
	return &Gauge{r: r, s: r.seriesLocked(f, labels, nil)}
}

// Histogram returns (creating on first use) a histogram series.
func (r *Registry) Histogram(name, help string, labels map[string]string, buckets []float64) *Histogram {
	if len(buckets) == 0 {
		buckets = DefaultDurationBuckets
	}
	bs := append([]float64(nil), buckets...)
	sort.Float64s(bs)
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.familyLocked(name, help, kindHistogram)
	return &Histogram{r: r, s: r.seriesLocked(f, labels, bs)}
}

// deleteSeries removes a single series from a family (a missing family or
// series is a no-op).
func (r *Registry) deleteSeries(name string, labels map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.families[name]
	if !ok {
		return
	}
	delete(f.series, labelsKey(labels))
}

// GaugeFunc registers a scrape-time gauge callback.
func (r *Registry) GaugeFunc(name, help string, fn func() float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gaugeFuncs = append(r.gaugeFuncs, gaugeFunc{name: name, help: help, fn: fn})
}

// Counter is a monotonically increasing metric handle.
type Counter struct {
	r *Registry
	s *series
}

// Inc adds one.
func (c *Counter) Inc() { c.Add(1) }

// Add adds v (negative values are clamped to zero).
func (c *Counter) Add(v float64) {
	if v < 0 {
		return
	}
	c.r.mu.Lock()
	c.s.value += v
	c.r.mu.Unlock()
}

// Gauge is a settable metric handle.
type Gauge struct {
	r *Registry
	s *series
}

// Set replaces the value.
func (g *Gauge) Set(v float64) {
	g.r.mu.Lock()
	g.s.value = v
	g.r.mu.Unlock()
}

// Add adjusts the value.
func (g *Gauge) Add(v float64) {
	g.r.mu.Lock()
	g.s.value += v
	g.r.mu.Unlock()
}

// Histogram is an observe-only metric handle.
type Histogram struct {
	r *Registry
	s *series
}

// Observe records one value.
func (h *Histogram) Observe(v float64) {
	h.r.mu.Lock()
	defer h.r.mu.Unlock()
	h.s.count++
	h.s.sum += v
	for i, b := range h.s.buckets {
		if v <= b {
			h.s.counts[i]++
			return
		}
	}
	h.s.counts[len(h.s.buckets)]++
}

// Handler serves the registry in the Prometheus text exposition format.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_ = r.Write(w)
	})
}

// Write renders the registry in the Prometheus text exposition format.
func (r *Registry) Write(w io.Writer) error {
	r.mu.Lock()
	names := append([]string(nil), r.order...)
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		f := r.families[name]
		if len(f.series) == 0 {
			continue
		}
		writeHeader(&b, name, f.help, f.kind)
		keys := make([]string, 0, len(f.series))
		for k := range f.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s := f.series[k]
			switch f.kind {
			case kindCounter, kindGauge:
				b.WriteString(name)
				writeLabels(&b, s.labels, "")
				b.WriteByte(' ')
				b.WriteString(formatFloat(s.value))
				b.WriteByte('\n')
			case kindHistogram:
				cum := uint64(0)
				for i, bound := range s.buckets {
					cum += s.counts[i]
					b.WriteString(name)
					b.WriteString("_bucket")
					writeLabels(&b, s.labels, "le="+strconv.Quote(formatFloat(bound)))
					b.WriteByte(' ')
					b.WriteString(strconv.FormatUint(cum, 10))
					b.WriteByte('\n')
				}
				cum += s.counts[len(s.buckets)]
				b.WriteString(name)
				b.WriteString("_bucket")
				writeLabels(&b, s.labels, `le="+Inf"`)
				b.WriteByte(' ')
				b.WriteString(strconv.FormatUint(cum, 10))
				b.WriteByte('\n')
				b.WriteString(name)
				b.WriteString("_sum")
				writeLabels(&b, s.labels, "")
				b.WriteByte(' ')
				b.WriteString(formatFloat(s.sum))
				b.WriteByte('\n')
				b.WriteString(name)
				b.WriteString("_count")
				writeLabels(&b, s.labels, "")
				b.WriteByte(' ')
				b.WriteString(strconv.FormatUint(s.count, 10))
				b.WriteByte('\n')
			}
		}
	}
	funcs := append([]gaugeFunc(nil), r.gaugeFuncs...)
	r.mu.Unlock()

	sort.Slice(funcs, func(i, j int) bool { return funcs[i].name < funcs[j].name })
	for _, gf := range funcs {
		v := gf.fn()
		writeHeader(&b, gf.name, gf.help, kindGauge)
		b.WriteString(gf.name)
		b.WriteByte(' ')
		b.WriteString(formatFloat(v))
		b.WriteByte('\n')
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeHeader(b *strings.Builder, name, help string, kind metricKind) {
	if help != "" {
		b.WriteString("# HELP " + name + " " + escapeHelp(help) + "\n")
	}
	typ := "counter"
	switch kind {
	case kindGauge:
		typ = "gauge"
	case kindHistogram:
		typ = "histogram"
	}
	b.WriteString("# TYPE " + name + " " + typ + "\n")
}

func writeLabels(b *strings.Builder, labels map[string]string, extra string) {
	if len(labels) == 0 && extra == "" {
		return
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b.WriteByte('{')
	first := true
	for _, k := range keys {
		if !first {
			b.WriteByte(',')
		}
		first = false
		b.WriteString(k)
		b.WriteString(`="`)
		b.WriteString(escapeLabelValue(labels[k]))
		b.WriteByte('"')
	}
	if extra != "" {
		if !first {
			b.WriteByte(',')
		}
		b.WriteString(extra)
	}
	b.WriteByte('}')
}

func labelsKey(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(0x1f)
		}
		b.WriteString(k)
		b.WriteByte(0x1e)
		b.WriteString(labels[k])
	}
	return b.String()
}

func escapeLabelValue(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func escapeHelp(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func formatFloat(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// Gate is the typed §9 metric set used by the Gate binary and tests.
type Gate struct {
	reg *Registry

	compileErrors *Counter
	regoErrors    *Counter
	activeSetMu   sync.Mutex
	activeHash    string
	activeGauge   *Gauge
	enforcedGauge *Gauge
}

// NewGate constructs the §9 metric set on a fresh registry.
func NewGate() *Gate {
	reg := NewRegistry()
	g := &Gate{reg: reg}
	g.compileErrors = reg.Counter("gate_policy_compile_errors_total", "Total policy compile failures.", nil)
	g.regoErrors = reg.Counter("gate_rego_eval_errors_total", "Total Rego evaluation errors (Rego bundles are deferred in this release; always 0).", nil)
	g.enforcedGauge = reg.Gauge("gate_enforced", "1 when admission enforcement is enabled, 0 when gate.enforced=false.", nil)
	g.enforcedGauge.Set(1)
	return g
}

// Registry returns the underlying registry (for GaugeFunc registration and
// the /metrics handler).
func (g *Gate) Registry() *Registry { return g.reg }

// SetEnforced records the gate.enforced state (1 enabled, 0 disabled).
func (g *Gate) SetEnforced(v bool) {
	if v {
		g.enforcedGauge.Set(1)
		return
	}
	g.enforcedGauge.Set(0)
}

// RecordDecision counts one evaluated verdict. rule_id is emitted once per
// deciding rule (or once with rule_id="" when no rule matched); decision,
// eval_point and reason label every series. Advisory/shadow outcomes use a
// would-<decision> decision label so they stay distinguishable from binding
// verdicts.
func (g *Gate) RecordDecision(decision, evalPoint string, ruleIDs []string, reason string) {
	base := map[string]string{
		"decision":   decision,
		"eval_point": evalPoint,
		"reason":     reason,
	}
	if len(ruleIDs) == 0 {
		base["rule_id"] = ""
		g.reg.Counter("gate_admission_decisions_total", "Admission and eval decisions by decision, eval point, deciding rule, and reason (advisory/shadow decisions use decision=would-<decision>).", base).Inc()
		return
	}
	seen := map[string]bool{}
	for _, id := range ruleIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		l := map[string]string{
			"decision":   decision,
			"eval_point": evalPoint,
			"reason":     reason,
			"rule_id":    id,
		}
		g.reg.Counter("gate_admission_decisions_total", "Admission and eval decisions by decision, eval point, deciding rule, and reason (advisory/shadow decisions use decision=would-<decision>).", l).Inc()
	}
}

// ObserveAdmission records one binding admission duration.
func (g *Gate) ObserveAdmission(d time.Duration) {
	g.reg.Histogram("gate_admission_duration_seconds", "Binding admission evaluation duration in seconds.", nil, nil).Observe(d.Seconds())
}

// SetInputStaleness records the staleness of one input source in seconds.
func (g *Gate) SetInputStaleness(source string, seconds float64) {
	if seconds < 0 {
		seconds = 0
	}
	g.reg.Gauge("gate_input_staleness_seconds", "Observed input staleness in seconds by source.", map[string]string{"source": source}).Set(seconds)
}

// SetPublishStateCacheHitRatio records the Registry publish-state cache hit
// ratio (§9 gate_publish_state_cache_hit_ratio).
func (g *Gate) SetPublishStateCacheHitRatio(ratio float64) {
	g.reg.Gauge("gate_publish_state_cache_hit_ratio", "Registry publish-state cache hit ratio (0-1).", nil).Set(ratio)
}

// IncVerificationFailure counts anchor or chain verifier failures.
func (g *Gate) IncVerificationFailure() {
	g.reg.Counter("gate_audit_verification_failures_total", "Total anchor/verifier failures reported to the audit verification_failed alert path.", nil).Inc()
}

// IncPolicyCompileError counts a policy compile failure.
func (g *Gate) IncPolicyCompileError() {
	if g.compileErrors != nil {
		g.compileErrors.Inc()
	}
}

// SetPolicyActiveSetHash exposes the active compiled policy-set hash as an
// info-style gauge value (1) labelled with the hash; the previous series is
// deleted so exactly one hash is exposed at a time.
func (g *Gate) SetPolicyActiveSetHash(hash string) {
	g.activeSetMu.Lock()
	defer g.activeSetMu.Unlock()
	if g.activeHash == hash {
		return
	}
	if g.activeHash != "" {
		g.reg.deleteSeries("gate_policy_active_set_hash", map[string]string{"hash": g.activeHash})
	}
	g.activeHash = hash
	g.activeGauge = g.reg.Gauge("gate_policy_active_set_hash", "Active compiled policy-set hash (info-style gauge, value 1).", map[string]string{"hash": hash})
	g.activeGauge.Set(1)
}

// Render writes the metric set (test helper).
func (g *Gate) Render(w io.Writer) error { return g.reg.Write(w) }
