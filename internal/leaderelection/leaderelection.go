// Package leaderelection is Gate's hand-rolled Lease-based leader election
// (coordination.k8s.io/v1) for the HA controller singleton (docs/design-gate.md
// §7.1, §7.2, §9): webhook serving stays on every replica, while background
// controllers run only on the lease holder. No client-go — the REST surface
// is the same in-cluster service-account pattern kubecond uses.
package leaderelection

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	// APIVersion is the Lease API group/version.
	APIVersion = "coordination.k8s.io/v1"

	tokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	caFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"

	maxBodyBytes = 1 << 20

	readinessFailureThreshold = 3
)

// Config configures one candidate. Zero-value timings get Kubernetes'
// conventional defaults.
type Config struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
	Namespace  string
	Name       string
	Identity   string

	LeaseDuration time.Duration
	RenewDeadline time.Duration
	RetryPeriod   time.Duration

	// OnStartedLeading runs in its own goroutine with a context cancelled
	// when leadership is lost (or the run context ends).
	OnStartedLeading func(ctx context.Context)
	// OnStoppedLeading runs after leadership is lost or released.
	OnStoppedLeading func()
	// OnError reports every failed lease round immediately (nil once a round
	// succeeds again), for health metrics and logging.
	OnError func(error)
	// OnReadiness reports readiness-relevant failures only: it fires with the
	// latest error once lease rounds have failed readinessFailureThreshold
	// times consecutively or gone without a successful round for
	// RenewDeadline, and with nil after any successful round. A single
	// transient failed round does not fire it.
	OnReadiness func(error)
	Log         *slog.Logger
}

// InClusterConfig builds a Config from pod service-account credentials.
func InClusterConfig(namespace, name, identity string) (Config, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT_HTTPS")
	if host == "" || port == "" {
		return Config{}, errors.New("leaderelection: KUBERNETES_SERVICE_HOST/PORT_HTTPS unset: not running in-cluster")
	}
	token, err := os.ReadFile(tokenFile)
	if err != nil {
		return Config{}, fmt.Errorf("leaderelection: service-account token: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return Config{}, fmt.Errorf("leaderelection: service-account CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return Config{}, errors.New("leaderelection: service-account CA bundle carries no PEM certificates")
	}
	hc := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		},
	}
	return Config{
		BaseURL:    "https://" + net.JoinHostPort(host, port),
		Token:      strings.TrimSpace(string(token)),
		HTTPClient: hc,
		Namespace:  namespace,
		Name:       name,
		Identity:   identity,
	}, nil
}

type lease struct {
	APIVersion string `json:"apiVersion,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Metadata   struct {
		Name            string `json:"name,omitempty"`
		Namespace       string `json:"namespace,omitempty"`
		ResourceVersion string `json:"resourceVersion,omitempty"`
	} `json:"metadata"`
	Spec leaseSpec `json:"spec"`
}

type leaseSpec struct {
	HolderIdentity       string `json:"holderIdentity,omitempty"`
	LeaseDurationSeconds int    `json:"leaseDurationSeconds,omitempty"`
	AcquireTime          string `json:"acquireTime,omitempty"`
	RenewTime            string `json:"renewTime,omitempty"`
	LeaseTransitions     int    `json:"leaseTransitions,omitempty"`
}

type candidate struct {
	cfg Config
	hc  *http.Client
	log *slog.Logger

	leaseDuration time.Duration
	renewDeadline time.Duration
	retryPeriod   time.Duration
}

func normalize(cfg Config) (*candidate, error) {
	if cfg.Namespace == "" || cfg.Name == "" || cfg.Identity == "" {
		return nil, errors.New("leaderelection: namespace, lease name, and identity are required")
	}
	if cfg.BaseURL == "" {
		return nil, errors.New("leaderelection: base URL is required")
	}
	c := &candidate{
		cfg:           cfg,
		hc:            cfg.HTTPClient,
		log:           cfg.Log,
		leaseDuration: cfg.LeaseDuration,
		renewDeadline: cfg.RenewDeadline,
		retryPeriod:   cfg.RetryPeriod,
	}
	if c.hc == nil {
		c.hc = &http.Client{Timeout: 5 * time.Second}
	}
	if c.log == nil {
		c.log = slog.Default()
	}
	if c.leaseDuration == 0 {
		c.leaseDuration = 15 * time.Second
	}
	if c.renewDeadline == 0 {
		c.renewDeadline = 10 * time.Second
	}
	if c.retryPeriod == 0 {
		c.retryPeriod = 2 * time.Second
	}
	if c.renewDeadline >= c.leaseDuration {
		return nil, fmt.Errorf("leaderelection: renew deadline %s must be shorter than lease duration %s", c.renewDeadline, c.leaseDuration)
	}
	if c.retryPeriod <= 0 || c.retryPeriod >= c.renewDeadline {
		return nil, fmt.Errorf("leaderelection: retry period %s must be in (0, %s)", c.retryPeriod, c.renewDeadline)
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	c.cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	return c, nil
}

// Run blocks as a candidate until ctx is cancelled. Leadership properties:
// the holder renews every RetryPeriod; if renewals fail for RenewDeadline
// the leader context is cancelled (OnStoppedLeading runs) and the candidate
// re-enters the acquire loop. On ctx cancellation the lease is released
// (holderIdentity cleared) when still held.
func Run(ctx context.Context, cfg Config) error {
	c, err := normalize(cfg)
	if err != nil {
		return err
	}
	var (
		leading      bool
		leaderCancel context.CancelFunc
		lastRenew    time.Time
	)
	stopLeading := func() {
		if leaderCancel != nil {
			leaderCancel()
			leaderCancel = nil
		}
		if !leading {
			return
		}
		leading = false
		if c.cfg.OnStoppedLeading != nil {
			c.cfg.OnStoppedLeading()
		}
	}
	defer stopLeading()

	ready := newReadinessGate(time.Now(), c.renewDeadline)
	timer := time.NewTimer(c.retryPeriod)
	defer timer.Stop()
	for {
		ok, err := c.tryAcquireOrRenew(ctx)
		now := time.Now()
		switch {
		case err != nil:
			c.log.Warn("leader election lease round failed", "lease", c.cfg.Name, "err", err)
			if c.cfg.OnError != nil {
				c.cfg.OnError(err)
			}
			if c.cfg.OnReadiness != nil && ready.failed(now) {
				c.cfg.OnReadiness(err)
			}
			if leading && now.Sub(lastRenew) >= c.renewDeadline {
				c.log.Warn("leader election renew deadline exceeded; stepping down", "lease", c.cfg.Name)
				stopLeading()
			}
		case ok:
			ready.succeeded(now)
			if c.cfg.OnError != nil {
				c.cfg.OnError(nil)
			}
			if c.cfg.OnReadiness != nil {
				c.cfg.OnReadiness(nil)
			}
			if !leading {
				leading = true
				lastRenew = now
				lctx, cancel := context.WithCancel(ctx)
				leaderCancel = cancel
				c.log.Info("leader election acquired lease", "lease", c.cfg.Name, "identity", c.cfg.Identity)
				if c.cfg.OnStartedLeading != nil {
					go c.cfg.OnStartedLeading(lctx)
				}
			} else {
				lastRenew = now
			}
		default:
			ready.succeeded(now)
			if c.cfg.OnError != nil {
				c.cfg.OnError(nil)
			}
			if c.cfg.OnReadiness != nil {
				c.cfg.OnReadiness(nil)
			}
			if leading && now.Sub(lastRenew) >= c.renewDeadline {
				c.log.Warn("leader election lost lease; stepping down", "lease", c.cfg.Name)
				stopLeading()
			}
		}
		select {
		case <-ctx.Done():
			stopLeading()
			if err := c.release(context.Background()); err != nil {
				c.log.Warn("leader election release failed", "lease", c.cfg.Name, "err", err)
			}
			return nil
		case <-timer.C:
			timer.Reset(c.retryPeriod)
		}
	}
}

type readinessGate struct {
	failures      int
	lastSuccess   time.Time
	renewDeadline time.Duration
}

func newReadinessGate(now time.Time, renewDeadline time.Duration) *readinessGate {
	return &readinessGate{lastSuccess: now, renewDeadline: renewDeadline}
}

func (g *readinessGate) succeeded(now time.Time) {
	g.failures = 0
	g.lastSuccess = now
}

func (g *readinessGate) failed(now time.Time) bool {
	g.failures++
	return g.failures >= readinessFailureThreshold || now.Sub(g.lastSuccess) >= g.renewDeadline
}

func (c *candidate) leaseSeconds() int {
	n := int((c.leaseDuration + time.Second - 1) / time.Second)
	if n < 1 {
		n = 1
	}
	return n
}

func (c *candidate) leasePath() string {
	return fmt.Sprintf("%s/apis/%s/namespaces/%s/leases/%s",
		c.cfg.BaseURL, APIVersion, url.PathEscape(c.cfg.Namespace), url.PathEscape(c.cfg.Name))
}

func (c *candidate) collectionPath() string {
	return fmt.Sprintf("%s/apis/%s/namespaces/%s/leases",
		c.cfg.BaseURL, APIVersion, url.PathEscape(c.cfg.Namespace))
}

var errLeaseConflict = errors.New("leaderelection: lease conflict")

func (c *candidate) tryAcquireOrRenew(ctx context.Context) (bool, error) {
	now := time.Now().UTC()
	current, status, err := c.get(ctx)
	if err != nil {
		return false, err
	}
	if status == http.StatusNotFound {
		l := &lease{APIVersion: APIVersion, Kind: "Lease"}
		l.Metadata.Name = c.cfg.Name
		l.Metadata.Namespace = c.cfg.Namespace
		l.Spec.HolderIdentity = c.cfg.Identity
		l.Spec.LeaseDurationSeconds = c.leaseSeconds()
		l.Spec.AcquireTime = formatMicro(now)
		l.Spec.RenewTime = formatMicro(now)
		err := c.put(ctx, c.collectionPath(), l, http.MethodPost)
		if errors.Is(err, errLeaseConflict) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return true, nil
	}
	if err != nil {
		return false, err
	}
	holder := current.Spec.HolderIdentity
	if holder != "" && holder != c.cfg.Identity && !c.expired(current, now) {
		return false, nil
	}
	ours := holder == c.cfg.Identity
	if !ours {
		current.Spec.LeaseTransitions++
		current.Spec.AcquireTime = formatMicro(now)
	}
	if current.Spec.AcquireTime == "" {
		current.Spec.AcquireTime = formatMicro(now)
	}
	current.Spec.HolderIdentity = c.cfg.Identity
	current.Spec.LeaseDurationSeconds = c.leaseSeconds()
	current.Spec.RenewTime = formatMicro(now)
	err = c.put(ctx, c.leasePath(), current, http.MethodPut)
	if errors.Is(err, errLeaseConflict) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (c *candidate) expired(l *lease, now time.Time) bool {
	if l.Spec.HolderIdentity == "" {
		return true
	}
	renew, err := time.Parse(time.RFC3339Nano, l.Spec.RenewTime)
	if err != nil {
		return true
	}
	dur := time.Duration(l.Spec.LeaseDurationSeconds) * time.Second
	if dur <= 0 {
		dur = c.leaseDuration
	}
	return now.After(renew.Add(dur))
}

func (c *candidate) release(ctx context.Context) error {
	current, status, err := c.get(ctx)
	if err != nil {
		if status == http.StatusNotFound {
			return nil
		}
		return err
	}
	if current.Spec.HolderIdentity != c.cfg.Identity {
		return nil
	}
	now := time.Now().UTC()
	current.Spec.HolderIdentity = ""
	current.Spec.RenewTime = formatMicro(now)
	current.Spec.LeaseDurationSeconds = 1
	err = c.put(ctx, c.leasePath(), current, http.MethodPut)
	if errors.Is(err, errLeaseConflict) {
		return nil
	}
	return err
}

// formatMicro renders a Kubernetes MicroTime (Lease acquireTime/renewTime):
// exactly six fractional digits — RFC3339Nano trims trailing zeros, which the
// apiserver rejects.
func formatMicro(t time.Time) string {
	return t.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z07:00")
}

func (c *candidate) get(ctx context.Context) (*lease, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.leasePath(), nil)
	if err != nil {
		return nil, 0, err
	}
	c.auth(req)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, http.StatusNotFound, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("lease GET %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var l lease
	if err := json.Unmarshal(body, &l); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("lease GET: undecodable object: %w", err)
	}
	return &l, resp.StatusCode, nil
}

func (c *candidate) put(ctx context.Context, target string, l *lease, method string) error {
	body, err := json.Marshal(l)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.auth(req)
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode <= 299:
		return nil
	case resp.StatusCode == http.StatusConflict:
		return errLeaseConflict
	default:
		return fmt.Errorf("lease %s %s: %s %s", method, req.URL.Path, resp.Status, strings.TrimSpace(string(respBody)))
	}
}

func (c *candidate) auth(req *http.Request) {
	if c.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
	req.Header.Set("Accept", "application/json")
}
