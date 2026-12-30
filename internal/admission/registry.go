package admission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/policy"
	"github.com/weftplane/weftplane-gate/internal/verify"
)

// UnavailableRecords is the no-registry-configured source: every lookup
// errors so admissions deny fail-closed-inputs (§5.7: C2 unavailable ⇒
// deny).
type UnavailableRecords struct{}

func (UnavailableRecords) Record(context.Context, string, string, string) (policy.Artifact, error) {
	return policy.Artifact{}, errors.New("registry records source not configured")
}

// RegistryRecords is the real RecordSource: a direct C2
// pull. The §5.7 view is cached in
// memory keyed by workspace|repo|digest — positive entries 60 s (the
// staleness bound), negative (unknown-digest) entries 10 s. A cached positive answer
// serves while C2 is unreachable until its 60 s freshness lapses; past
// that the state is unknown and Record errors, denying fail-closed-inputs
// (§5.7: C2 unavailable ⇒ deny).
//
// The workspace argument is the identity-mapped workspace id,
// forwarded as the registry viewer context (never contradicted
// by a query param). Gate reads at deploy scope (role deployer), so a
// successful resolve is the deploy-visibility fact itself.
type RegistryRecords struct {
	base string
	hc   *http.Client

	mu      sync.Mutex
	entries map[string]regEntry
	order   []string         // FIFO eviction keys
	now     func() time.Time // overridable for tests

	hits   atomic.Int64
	misses atomic.Int64
}

// CacheHitRatio is the §9 gate_publish_state_cache_hit_ratio value: cached
// lookups over all lookups (0 before the first lookup).
func (r *RegistryRecords) CacheHitRatio() float64 {
	h, m := r.hits.Load(), r.misses.Load()
	if h+m == 0 {
		return 0
	}
	return float64(h) / float64(h+m)
}

type regEntry struct {
	art      policy.Artifact
	fetched  time.Time
	negative bool
}

const (
	regPositiveTTL = 60 * time.Second
	regNegativeTTL = 10 * time.Second
	regCacheMax    = 1024 // FIFO cap on cached coordinates
)

// NewRegistryRecords builds the C2 records client.
func NewRegistryRecords(baseURL string) (*RegistryRecords, error) {
	if baseURL == "" {
		return nil, fmt.Errorf("registry records: empty base URL")
	}
	return &RegistryRecords{
		base:    strings.TrimSuffix(baseURL, "/"),
		hc:      &http.Client{Timeout: 3 * time.Second},
		entries: map[string]regEntry{},
		now:     time.Now,
	}, nil
}

// Record resolves (workspace, repo, digest) through C2: resolve for the
// publish-state facts and the resolved version's own referral set (3b F6 —
// the detail leg serves latest-version sets, catalog-summary semantics,
// never consumed here), the artifact detail for curation, the verification
// record for cosign/scan/provenance. Resolve and detail failures deny the
// whole record; a failed verification pull tolerantly leaves its fields
// empty so the dependent rules deny unevaluated.
func (r *RegistryRecords) Record(ctx context.Context, workspace, repo, digest string) (policy.Artifact, error) {
	art, negative, ok, err := r.lookup(ctx, workspace, repo, digest)
	if err != nil {
		return policy.Artifact{}, err
	}
	if !ok || negative {
		return policy.Artifact{}, nil
	}
	return art, nil
}

// lookup consults the cache then C2, storing the fresh answer. ok=false
// means the digest is unknown to the view (negative-cache hit or 404).
// Entries key on ALL coordinates (workspace|repo|digest, 3b HIGH-1) — a
// digest alone is not an identity, and cross-workspace/cross-repo reuse
// within the TTL would serve one caller another's record.
func (r *RegistryRecords) lookup(ctx context.Context, workspace, repo, digest string) (policy.Artifact, bool, bool, error) {
	key := workspace + "|" + repo + "|" + digest
	now := r.now()
	r.mu.Lock()
	if e, ok := r.entries[key]; ok {
		ttl := regPositiveTTL
		if e.negative {
			ttl = regNegativeTTL
		}
		if age := now.Sub(e.fetched); age <= ttl {
			r.hits.Add(1)
			r.mu.Unlock()
			if e.negative {
				return policy.Artifact{}, true, false, nil
			}
			e.art.StaleSeconds = int(age / time.Second)
			return e.art, false, true, nil
		}
	}
	r.mu.Unlock()
	r.misses.Add(1)

	art, negative, err := r.fetch(ctx, workspace, repo, digest)
	if err != nil {
		return policy.Artifact{}, false, false, err
	}
	r.mu.Lock()
	if _, exists := r.entries[key]; !exists {
		if len(r.order) >= regCacheMax {
			delete(r.entries, r.order[0])
			r.order = r.order[1:]
		}
		r.order = append(r.order, key)
	}
	r.entries[key] = regEntry{art: art, fetched: now, negative: negative}
	r.mu.Unlock()
	return art, negative, true, nil
}

type resolveResponse struct {
	ArtifactID  string `json:"artifactId"`
	VersionID   string `json:"versionId"`
	Version     string `json:"version"`
	Digest      string `json:"digest"`
	PolicyState string `json:"policyState"`
	Referrals   []struct {
		Kind           string `json:"kind"`
		Name           string `json:"name"`
		ResolvedDigest string `json:"resolvedDigest"`
	} `json:"referrals"`
}

type artifactDetail struct {
	Curation struct {
		Status string `json:"status"`
	} `json:"curation"`
}

type verificationResponse struct {
	Cosign struct {
		Status string `json:"status"`
	} `json:"cosign"`
	SBOM struct {
		Digest string `json:"digest"`
	} `json:"sbom"`
	Provenance struct {
		Status string `json:"status"`
	} `json:"provenance"`
	Scan struct {
		Critical  int    `json:"critical"`
		High      int    `json:"high"`
		ScannedAt string `json:"scanned_at"`
	} `json:"scan"`
}

func (r *RegistryRecords) fetch(ctx context.Context, workspace, repo, digest string) (policy.Artifact, bool, error) {
	// Host-ful CR values strip at ingest: ns feeds derived strings
	// (referral repos) that must be canonical from the start (lead ruling).
	ns, t, name, ok := parseRepoPath(verify.BareRepo(repo))
	if !ok {
		// Not a C3 weftplane repo path: no catalog entry can exist.
		return policy.Artifact{}, true, nil
	}
	res, status, err := r.get(ctx, workspace, fmt.Sprintf("/v1/resolve?type=%s&name=%s&digest=%s",
		url.QueryEscape(t), url.QueryEscape(name), url.QueryEscape(digest)))
	if err != nil {
		return policy.Artifact{}, false, err
	}
	art := policy.Artifact{
		Type: t, Name: name, Digest: digest, Workspace: workspace,
		VisibleForDeploy: true, // resolve succeeded at deploy scope (role deployer)
	}
	switch {
	case status == http.StatusNotFound:
		return policy.Artifact{}, true, nil
	case status == http.StatusGone:
		// Tombstoned: the 410 carries no policy state; not-committed is
		// the conservative fact (publish-committed and not-tombstoned
		// both deny, the latter naming the tombstone).
		art.Tombstoned = true
		art.PublishState = "policy-pending"
		return art, false, nil
	case status != http.StatusOK:
		return policy.Artifact{}, false, fmt.Errorf("registry resolve %s: status %d", t+"/"+name, status)
	}
	var rr resolveResponse
	if err := json.Unmarshal(res, &rr); err != nil {
		return policy.Artifact{}, false, fmt.Errorf("registry resolve: %w", err)
	}
	art.Version = rr.Version
	art.PublishState = publishStateOf(rr.PolicyState)
	for _, ref := range rr.Referrals {
		art.Referrals = append(art.Referrals, policy.Referral{
			Kind: ref.Kind, Name: ref.Name, ResolvedDigest: ref.ResolvedDigest,
			Repo: ns + "/weftplane/" + referralTypeOf(ref.Kind) + "/" + ref.Name,
		})
	}

	detail, dstatus, err := r.get(ctx, workspace, "/v1/artifacts/"+url.PathEscape(rr.ArtifactID))
	if err != nil {
		return policy.Artifact{}, false, err
	}
	if dstatus != http.StatusOK {
		return policy.Artifact{}, false, fmt.Errorf("registry artifact detail %s: status %d", rr.ArtifactID, dstatus)
	}
	var ad artifactDetail
	if err := json.Unmarshal(detail, &ad); err != nil {
		return policy.Artifact{}, false, fmt.Errorf("registry artifact detail: %w", err)
	}
	art.Curation = ad.Curation.Status

	body, vstatus, err := r.get(ctx, workspace,
		"/v1/artifacts/"+url.PathEscape(rr.ArtifactID)+"/versions/"+url.PathEscape(rr.Version)+"/verification")
	if err == nil && vstatus == http.StatusOK {
		var vr verificationResponse
		if json.Unmarshal(body, &vr) == nil {
			art.CosignStatus = vr.Cosign.Status
			art.SBOMDigest = vr.SBOM.Digest
			art.ProvenanceStatus = vr.Provenance.Status
			art.Scan = policy.Scan{Critical: vr.Scan.Critical, High: vr.Scan.High, ScannedAt: vr.Scan.ScannedAt}
		}
	}
	return art, false, nil
}

// parseRepoPath splits the C3 repo path `<ns>/weftplane/<type>/<name>`
// (§3.3). Anything else is not a weftplane catalog path.
func parseRepoPath(repo string) (ns, t, name string, ok bool) {
	parts := strings.Split(repo, "/")
	if len(parts) < 4 {
		return "", "", "", false
	}
	n, typ := parts[len(parts)-1], parts[len(parts)-2]
	if parts[len(parts)-3] != "weftplane" {
		return "", "", "", false
	}
	switch typ {
	case "agent", "mcp", "skill", "prompt":
	default:
		return "", "", "", false
	}
	return strings.Join(parts[:len(parts)-3], "/"), typ, n, true
}

// referralTypeOf maps a referral kind to its catalog path segment (§3.3);
// subAgent resolves to agent artifacts (registry spec.ReferralKindTypes),
// so its pulls — and its §5.8.6 verification — address the agent path.
func referralTypeOf(kind string) string {
	if kind == "subAgent" {
		return "agent"
	}
	return kind
}

// publishStateOf maps the registry's policy_state to the §5.7 view
// vocabulary 1:1; an unknown value maps to "" (unknown ⇒ deny).
func publishStateOf(ps string) string {
	switch ps {
	case "clear":
		return "committed"
	case "pending":
		return "policy-pending"
	default:
		return ""
	}
}

// get issues an authenticated C2 read: the forwarded context
// names Gate's own service identity reading at deploy scope
// for the release's workspace.
func (r *RegistryRecords) get(ctx context.Context, workspace, path string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.base+path, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("X-Weftplane-Actor-Type", "service")
	req.Header.Set("X-Weftplane-Actor-Id", "gate")
	req.Header.Set("X-Weftplane-Workspace-Id", workspace)
	req.Header.Set("X-Weftplane-Role", "deployer")
	req.Header.Set("X-Weftplane-Service", "gate")
	req.Header.Set("X-Request-Id", audit.NewUUIDv7())
	resp, err := r.hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, 0, err
	}
	return body, resp.StatusCode, nil
}
