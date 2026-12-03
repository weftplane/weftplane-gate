package verify

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

// manifestDigestRe is the full input contract (review F-G1): anything else
// is rejected before it reaches cache keys (a "|" would collide entries
// across artifacts) or URL paths.
var manifestDigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// weftplaneConfigPrefix is the config media type family §5.8.1 requires:
// application/vnd.weftplane.<type>.v1+json — anything else is a baseline
// deny (the manifest is not a Weftplane artifact).
const weftplaneConfigPrefix = "application/vnd.weftplane."

// Result is the Gate-local verification evidence recorded in the decision
// (§5.5 evidence.cosign).
type Result struct {
	Status    string   `json:"status"`
	Findings  []string `json:"findings,omitempty"`
	CheckedAt string   `json:"checkedAt"`
}

// Verifier runs Gate-local verification with an LRU cache keyed by
// (repo, digest, roots version) and a 5-minute TTL (§5.8.1).
type Verifier struct {
	oci   *Client
	roots *Roots

	mu      sync.Mutex
	entries map[string]cacheEntry
	order   []string
	max     int
}

type cacheEntry struct {
	result   Result
	expires  time.Time
	inserted int // monotonic counter for FIFO eviction
}

// NewVerifier builds a verifier over an OCI client and a roots set.
func NewVerifier(oci *Client, roots *Roots) (*Verifier, error) {
	if oci == nil {
		return nil, errors.New("verify: nil oci client")
	}
	if roots == nil {
		return nil, errors.New("verify: nil roots")
	}
	return &Verifier{oci: oci, roots: roots, entries: map[string]cacheEntry{}, max: 1024}, nil
}

// VerifyDigest verifies the artifact at (repo, manifestDigest) per §5.8.1:
// pull the manifest by digest (re-hashed), require a Weftplane config media
// type, fetch the referrer-tag bundle, and verify against the bundled
// roots. A missing bundle is the honest StatusUnsigned; any failure to
// establish trust is recorded, never silently dropped.
func (v *Verifier) VerifyDigest(ctx context.Context, repo, manifestDigest string) (Result, error) {
	if !manifestDigestRe.MatchString(manifestDigest) {
		return Result{}, errors.New("verify: manifest digest must match sha256:[0-9a-f]{64}")
	}
	key := repo + "|" + manifestDigest + "|" + v.roots.Version()

	v.mu.Lock()
	if e, ok := v.entries[key]; ok && time.Now().Before(e.expires) {
		v.mu.Unlock()
		return e.result, nil
	}
	v.mu.Unlock()

	res, err := v.verifyFresh(ctx, repo, manifestDigest)
	if err != nil {
		return Result{}, err
	}
	v.store(key, res)
	return res, nil
}

func (v *Verifier) verifyFresh(ctx context.Context, repo, manifestDigest string) (Result, error) {
	mf, err := v.oci.PullManifestByDigest(ctx, repo, manifestDigest)
	if err != nil {
		return Result{}, fmt.Errorf("verify: manifest pull: %w", err)
	}
	cfg := mf.Config.MediaType
	if !strings.HasPrefix(cfg, weftplaneConfigPrefix) || !strings.HasSuffix(cfg, ".v1+json") {
		return Result{
			Status:    StatusUntrusted,
			Findings:  []string{fmt.Sprintf("config media type %q is not a weftplane artifact type (%s<type>.v1+json)", cfg, weftplaneConfigPrefix)},
			CheckedAt: nowRFC3339(),
		}, nil
	}

	bundles, found, err := v.oci.FetchBundle(ctx, repo, manifestDigest)
	if err != nil {
		return Result{}, fmt.Errorf("verify: signature fetch: %w", err)
	}
	material := &Material{}
	if found {
		material.Bundles = bundles
	}
	status, findings := Verify(material, manifestDigest, v.roots)
	return Result{Status: status, Findings: findings, CheckedAt: nowRFC3339()}, nil
}

func (v *Verifier) store(key string, res Result) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.entries[key]; !ok && len(v.order) >= v.max {
		oldest := v.order[0]
		delete(v.entries, oldest)
		v.order = v.order[1:]
	}
	if _, ok := v.entries[key]; !ok {
		v.order = append(v.order, key)
	}
	v.entries[key] = cacheEntry{result: res, expires: time.Now().Add(5 * time.Minute)}
}

func nowRFC3339() string { return time.Now().UTC().Format(time.RFC3339) }
