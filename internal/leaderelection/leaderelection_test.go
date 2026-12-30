package leaderelection_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gate/internal/leaderelection"
)

type leaseObj struct {
	APIVersion string `json:"apiVersion,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Metadata   struct {
		Name            string `json:"name,omitempty"`
		Namespace       string `json:"namespace,omitempty"`
		ResourceVersion string `json:"resourceVersion,omitempty"`
	} `json:"metadata"`
	Spec struct {
		HolderIdentity       string `json:"holderIdentity,omitempty"`
		LeaseDurationSeconds int    `json:"leaseDurationSeconds,omitempty"`
		AcquireTime          string `json:"acquireTime,omitempty"`
		RenewTime            string `json:"renewTime,omitempty"`
		LeaseTransitions     int    `json:"leaseTransitions,omitempty"`
	} `json:"spec"`
}

type fakeAPI struct {
	mu               sync.Mutex
	lease            *leaseObj
	authSeen         string
	failAll          bool
	conflictRelease  bool
	conflictPostOnce bool
	writes           int
}

func newFakeAPI(t *testing.T, initial *leaseObj) (*fakeAPI, *httptest.Server) {
	t.Helper()
	f := &fakeAPI{lease: initial}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/apis/coordination.k8s.io/v1/namespaces/gate/leases"
		if r.URL.Path != prefix && r.URL.Path != prefix+"/gate-controller" {
			http.NotFound(w, r)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.authSeen = r.Header.Get("Authorization")
		if f.failAll {
			http.Error(w, "injected failure", http.StatusInternalServerError)
			return
		}
		switch r.Method {
		case http.MethodGet:
			if f.lease == nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(f.lease)
		case http.MethodPost:
			if f.conflictPostOnce {
				f.conflictPostOnce = false
				other := &leaseObj{APIVersion: leaderelection.APIVersion, Kind: "Lease"}
				other.Metadata.Name = "gate-controller"
				other.Metadata.Namespace = "gate"
				other.Metadata.ResourceVersion = "1"
				other.Spec.HolderIdentity = "someone-else"
				other.Spec.LeaseDurationSeconds = 60
				other.Spec.RenewTime = time.Now().UTC().Format(time.RFC3339Nano)
				f.lease = other
				writeStatus(w, http.StatusConflict, "already exists")
				return
			}
			var l leaseObj
			if err := json.NewDecoder(r.Body).Decode(&l); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if !validLeaseMicroTimes(l) {
				writeStatus(w, http.StatusBadRequest, "cannot parse MicroTime as .000000")
				return
			}
			l.Metadata.ResourceVersion = "1"
			f.lease = &l
			f.writes++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(l)
		case http.MethodPut:
			var l leaseObj
			if err := json.NewDecoder(r.Body).Decode(&l); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if !validLeaseMicroTimes(l) {
				writeStatus(w, http.StatusBadRequest, "cannot parse MicroTime as .000000")
				return
			}
			if f.conflictRelease && l.Spec.HolderIdentity == "" {
				writeStatus(w, http.StatusConflict, "conflict")
				return
			}
			if f.lease != nil {
				l.Metadata.ResourceVersion = f.lease.Metadata.ResourceVersion + "x"
			}
			f.lease = &l
			f.writes++
			_ = json.NewEncoder(w).Encode(l)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func writeStatus(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(`{"message":"` + msg + `"}`))
}

// validLeaseMicroTimes mirrors the apiserver's MicroTime decode: acquireTime
// and renewTime must carry exactly six fractional digits.
func validLeaseMicroTimes(l leaseObj) bool {
	const layout = "2006-01-02T15:04:05.000000Z07:00"
	for _, s := range []string{l.Spec.AcquireTime, l.Spec.RenewTime} {
		if s == "" {
			continue
		}
		if _, err := time.Parse(layout, s); err != nil {
			return false
		}
	}
	return true
}

func (f *fakeAPI) snapshot() (leaseObj, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lease == nil {
		return leaseObj{}, false
	}
	return *f.lease, true
}

func (f *fakeAPI) setFail(v bool) {
	f.mu.Lock()
	f.failAll = v
	f.mu.Unlock()
}

func (f *fakeAPI) setConflictRelease(v bool) {
	f.mu.Lock()
	f.conflictRelease = v
	f.mu.Unlock()
}

func (f *fakeAPI) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writes
}

type tracker struct {
	mu        sync.Mutex
	starts    int
	stops     int
	leaderCtx []context.Context
	startCh   chan struct{}
	stopCh    chan struct{}
}

func newTracker() *tracker {
	return &tracker{startCh: make(chan struct{}, 10), stopCh: make(chan struct{}, 10)}
}

func (tr *tracker) cfg() (start func(context.Context), stop func()) {
	start = func(ctx context.Context) {
		tr.mu.Lock()
		tr.starts++
		tr.leaderCtx = append(tr.leaderCtx, ctx)
		tr.mu.Unlock()
		tr.startCh <- struct{}{}
		<-ctx.Done()
	}
	stop = func() {
		tr.mu.Lock()
		tr.stops++
		tr.mu.Unlock()
		tr.stopCh <- struct{}{}
	}
	return start, stop
}

func (tr *tracker) counts() (int, int) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return tr.starts, tr.stops
}

func (tr *tracker) lastLeaderCtx() context.Context {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.leaderCtx) == 0 {
		return nil
	}
	return tr.leaderCtx[len(tr.leaderCtx)-1]
}

func baseConfig(baseURL, identity string, tr *tracker) leaderelection.Config {
	start, stop := tr.cfg()
	return leaderelection.Config{
		BaseURL: baseURL, Token: "lease-token", Namespace: "gate", Name: "gate-controller", Identity: identity,
		LeaseDuration: 250 * time.Millisecond, RenewDeadline: 150 * time.Millisecond, RetryPeriod: 10 * time.Millisecond,
		OnStartedLeading: start, OnStoppedLeading: stop,
	}
}

func TestNormalizeValidation(t *testing.T) {
	valid := leaderelection.Config{BaseURL: "http://127.0.0.1:1", Namespace: "gate", Name: "gate-controller", Identity: "me"}
	cases := map[string]func(*leaderelection.Config){
		"missing namespace": func(c *leaderelection.Config) { c.Namespace = "" },
		"missing name":      func(c *leaderelection.Config) { c.Name = "" },
		"missing identity":  func(c *leaderelection.Config) { c.Identity = "" },
		"missing base url":  func(c *leaderelection.Config) { c.BaseURL = "" },
		"bad renew deadline": func(c *leaderelection.Config) {
			c.LeaseDuration = 10 * time.Second
			c.RenewDeadline = 10 * time.Second
		},
		"bad retry period": func(c *leaderelection.Config) {
			c.LeaseDuration = 10 * time.Second
			c.RenewDeadline = 5 * time.Second
			c.RetryPeriod = 5 * time.Second
		},
		"negative retry period": func(c *leaderelection.Config) {
			c.LeaseDuration = 10 * time.Second
			c.RenewDeadline = 5 * time.Second
			c.RetryPeriod = -time.Second
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := valid
			mutate(&cfg)
			if err := leaderelection.Run(context.Background(), cfg); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestInClusterConfigUnsetEnv(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT_HTTPS", "")
	if _, err := leaderelection.InClusterConfig("gate", "gate-controller", "me"); err == nil {
		t.Fatal("expected error outside cluster")
	}
}

func TestAcquireRenewAndRelease(t *testing.T) {
	f, srv := newFakeAPI(t, nil)
	tr := newTracker()
	cfg := baseConfig(srv.URL, "gate-a", tr)
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- leaderelection.Run(ctx, cfg) }()
	select {
	case <-tr.startCh:
	case <-time.After(2 * time.Second):
		t.Fatal("did not acquire")
	}
	l, ok := f.snapshot()
	if !ok || l.Spec.HolderIdentity != "gate-a" || l.Spec.LeaseDurationSeconds != 1 || l.Spec.AcquireTime == "" {
		t.Fatalf("lease after acquire = %+v, ok=%v", l, ok)
	}
	if l.Metadata.Name != "gate-controller" || l.Metadata.Namespace != "gate" || l.APIVersion != leaderelection.APIVersion {
		t.Fatalf("lease metadata = %+v", l.Metadata)
	}
	f.mu.Lock()
	auth := f.authSeen
	f.mu.Unlock()
	if auth != "Bearer lease-token" {
		t.Fatalf("auth = %q", auth)
	}
	before := f.writeCount()
	deadline := time.Now().Add(time.Second)
	for f.writeCount() <= before && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if f.writeCount() <= before {
		t.Fatal("lease was not renewed")
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return on cancel")
	}
	l, _ = f.snapshot()
	if l.Spec.HolderIdentity != "" {
		t.Fatalf("release did not clear holder: %+v", l.Spec)
	}
	starts, stops := tr.counts()
	if starts != 1 || stops != 1 {
		t.Fatalf("starts=%d stops=%d", starts, stops)
	}
	if c := tr.lastLeaderCtx(); c == nil || c.Err() == nil {
		t.Fatalf("leader context not cancelled: %v", c)
	}
	if cfg := tr.lastLeaderCtx(); cfg == nil {
		t.Fatal("missing leader ctx")
	}
}

func TestContendsOnHeldLease(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	held := &leaseObj{APIVersion: leaderelection.APIVersion, Kind: "Lease"}
	held.Metadata.Name, held.Metadata.Namespace, held.Metadata.ResourceVersion = "gate-controller", "gate", "1"
	held.Spec.HolderIdentity = "other"
	held.Spec.LeaseDurationSeconds = 60
	held.Spec.RenewTime = now
	f, srv := newFakeAPI(t, held)
	tr := newTracker()
	cfg := baseConfig(srv.URL, "gate-b", tr)
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- leaderelection.Run(ctx, cfg) }()
	select {
	case <-tr.startCh:
		t.Fatal("must not acquire a live lease held by another identity")
	case <-time.After(80 * time.Millisecond):
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Run err = %v", err)
	}
	l, _ := f.snapshot()
	if l.Spec.HolderIdentity != "other" || f.writeCount() != 0 {
		t.Fatalf("held lease mutated: %+v writes=%d", l.Spec, f.writeCount())
	}
	if starts, stops := tr.counts(); starts != 0 || stops != 0 {
		t.Fatalf("starts=%d stops=%d", starts, stops)
	}
}

func TestTakesOverExpiredLease(t *testing.T) {
	old := &leaseObj{APIVersion: leaderelection.APIVersion, Kind: "Lease"}
	old.Metadata.Name, old.Metadata.Namespace, old.Metadata.ResourceVersion = "gate-controller", "gate", "4"
	old.Spec.HolderIdentity = "dead-holder"
	old.Spec.LeaseDurationSeconds = 10
	old.Spec.AcquireTime = "2020-01-01T00:00:00Z"
	old.Spec.RenewTime = "2020-01-01T00:00:00Z"
	old.Spec.LeaseTransitions = 2
	f, srv := newFakeAPI(t, old)
	tr := newTracker()
	cfg := baseConfig(srv.URL, "gate-c", tr)
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- leaderelection.Run(ctx, cfg) }()
	select {
	case <-tr.startCh:
	case <-time.After(2 * time.Second):
		t.Fatal("did not take over expired lease")
	}
	l, _ := f.snapshot()
	if l.Spec.HolderIdentity != "gate-c" || l.Spec.LeaseTransitions != 3 {
		t.Fatalf("takeover lease = %+v", l.Spec)
	}
	if l.Spec.AcquireTime == old.Spec.AcquireTime || l.Spec.RenewTime == old.Spec.RenewTime {
		t.Fatalf("takeover did not refresh times: %+v", l.Spec)
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Run err = %v", err)
	}
	l, _ = f.snapshot()
	if l.Spec.HolderIdentity != "" {
		t.Fatalf("holder not cleared: %+v", l.Spec)
	}
}

func TestCreateConflictDoesNotAcquire(t *testing.T) {
	f, srv := newFakeAPI(t, nil)
	f.conflictPostOnce = true
	tr := newTracker()
	cfg := baseConfig(srv.URL, "gate-d", tr)
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- leaderelection.Run(ctx, cfg) }()
	select {
	case <-tr.startCh:
		t.Fatal("conflicting create must not acquire")
	case <-time.After(80 * time.Millisecond):
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Run err = %v", err)
	}
	l, _ := f.snapshot()
	if l.Spec.HolderIdentity != "someone-else" {
		t.Fatalf("lease = %+v", l.Spec)
	}
}

func TestStepsDownAfterRenewDeadlineAndReacquires(t *testing.T) {
	f, srv := newFakeAPI(t, nil)
	tr := newTracker()
	cfg := baseConfig(srv.URL, "gate-e", tr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- leaderelection.Run(ctx, cfg) }()
	select {
	case <-tr.startCh:
	case <-time.After(2 * time.Second):
		t.Fatal("did not acquire")
	}
	firstCtx := tr.lastLeaderCtx()
	f.setFail(true)
	select {
	case <-tr.stopCh:
	case <-time.After(2 * time.Second):
		t.Fatal("did not step down after renew deadline")
	}
	if firstCtx.Err() == nil {
		t.Fatal("leader context must be cancelled on stepdown")
	}
	f.setFail(false)
	select {
	case <-tr.startCh:
	case <-time.After(2 * time.Second):
		t.Fatal("did not reacquire after API recovery")
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit")
	}
	starts, stops := tr.counts()
	if starts != 2 || stops < 2 {
		t.Fatalf("starts=%d stops=%d, want reacquire + final stop", starts, stops)
	}
}

func TestOnErrorCallbackSurfacesAndClears(t *testing.T) {
	f, srv := newFakeAPI(t, nil)
	tr := newTracker()
	cfg := baseConfig(srv.URL, "gate-g", tr)
	errCh := make(chan error, 64)
	cfg.OnError = func(err error) {
		select {
		case errCh <- err:
		default:
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	errRun := make(chan error, 1)
	go func() { errRun <- leaderelection.Run(ctx, cfg) }()
	select {
	case <-tr.startCh:
	case <-time.After(2 * time.Second):
		t.Fatal("did not acquire")
	}
	f.setFail(true)
	deadline := time.Now().Add(2 * time.Second)
	sawErr := false
	for !sawErr && time.Now().Before(deadline) {
		select {
		case err := <-errCh:
			if err != nil {
				sawErr = true
			}
		case <-time.After(20 * time.Millisecond):
		}
	}
	if !sawErr {
		t.Fatal("leader-election error was not surfaced via OnError")
	}
	f.setFail(false)
	deadline = time.Now().Add(2 * time.Second)
	sawRecovery := false
	for !sawRecovery && time.Now().Before(deadline) {
		select {
		case err := <-errCh:
			if err == nil {
				sawRecovery = true
			}
		case <-time.After(20 * time.Millisecond):
		}
	}
	if !sawRecovery {
		t.Fatal("OnError was not cleared after a successful lease round")
	}
	cancel()
	select {
	case err := <-errRun:
		if err != nil {
			t.Fatalf("Run err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit")
	}
}

func TestOnReadinessDebouncesTransientFailuresAndClears(t *testing.T) {
	f, srv := newFakeAPI(t, nil)
	tr := newTracker()
	cfg := baseConfig(srv.URL, "gate-h", tr)
	cfg.RetryPeriod = 100 * time.Millisecond
	cfg.RenewDeadline = time.Second
	cfg.LeaseDuration = 5 * time.Second
	type event struct {
		readiness bool
		err       error
	}
	events := make(chan event, 128)
	cfg.OnError = func(err error) { events <- event{err: err} }
	cfg.OnReadiness = func(err error) { events <- event{readiness: true, err: err} }
	waitEvent := func(wantReadiness, wantErr bool) error {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case ev := <-events:
				if ev.readiness == wantReadiness && (ev.err != nil) == wantErr {
					return ev.err
				}
			case <-deadline:
				t.Fatalf("timed out waiting for readiness=%v err=%v", wantReadiness, wantErr)
				return nil
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	errRun := make(chan error, 1)
	go func() { errRun <- leaderelection.Run(ctx, cfg) }()
	waitEvent(true, false)

	f.setFail(true)
	waitEvent(false, true)
	select {
	case ev := <-events:
		if ev.readiness {
			t.Fatalf("single failed lease round fired readiness: %v", ev.err)
		}
	default:
	}
	f.setFail(false)
	waitEvent(true, false)

	f.setFail(true)
	if err := waitEvent(true, true); err == nil {
		t.Fatal("persistent failures must report a readiness error")
	}
	f.setFail(false)
	waitEvent(true, false)

	cancel()
	select {
	case err := <-errRun:
		if err != nil {
			t.Fatalf("Run err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit")
	}
}

func TestReleaseConflictTolerated(t *testing.T) {
	f, srv := newFakeAPI(t, nil)
	tr := newTracker()
	cfg := baseConfig(srv.URL, "gate-f", tr)
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- leaderelection.Run(ctx, cfg) }()
	select {
	case <-tr.startCh:
	case <-time.After(2 * time.Second):
		t.Fatal("did not acquire")
	}
	f.setConflictRelease(true)
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("release conflict must be tolerated, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit")
	}
}

func TestLeasePathEscapesNamespaceAndName(t *testing.T) {
	// Path escaping is exercised indirectly; ensure odd names produce a
	// request the server rejects without panicking rather than a bad URL.
	cfg := leaderelection.Config{BaseURL: "http://127.0.0.1:1", Namespace: "a b", Name: "n/m", Identity: "me", RetryPeriod: time.Millisecond, RenewDeadline: 2 * time.Millisecond, LeaseDuration: 10 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := leaderelection.Run(ctx, cfg)
	if err != nil && !strings.Contains(err.Error(), "context deadline") {
		t.Fatalf("unexpected error: %v", err)
	}
}
