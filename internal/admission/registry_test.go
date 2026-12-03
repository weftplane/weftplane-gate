package admission

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/policy"
	"github.com/weftplane/weftplane-gate/internal/verify"
)

// fakeC2 is a registry C2 stand-in: explicit per-path status+body replies.
type fakeC2 struct {
	srv      *httptest.Server
	replies  map[string]fakeReply
	failFast atomic.Bool // flip to simulate the registry going unreachable
	requests atomic.Int64

	pathMu sync.Mutex
	paths  []string // request paths seen, for wire-shape pins
}

type fakeReply struct {
	status int
	body   string
}

// saw reports whether the given path was ever requested.
func (f *fakeC2) saw(path string) bool {
	f.pathMu.Lock()
	defer f.pathMu.Unlock()
	for _, p := range f.paths {
		if p == path {
			return true
		}
	}
	return false
}

func newFakeC2(t *testing.T, replies map[string]fakeReply) *fakeC2 {
	t.Helper()
	f := &fakeC2{replies: replies}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		f.pathMu.Lock()
		f.paths = append(f.paths, r.URL.Path)
		f.pathMu.Unlock()
		if f.failFast.Load() {
			panic(http.ErrAbortHandler) // transport-level failure
		}
		for path, rep := range f.replies {
			if r.URL.Path == path {
				w.WriteHeader(rep.status)
				_, _ = w.Write([]byte(rep.body))
				return
			}
		}
		http.NotFound(w, r)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// regRepo is a C3 weftplane repo path (§3.3) — distinct from the stub
// tests' non-C3 testRepo.
const regRepo = "acme-ns/weftplane/agent/hello-sre"

func registryReplies(policyState string) map[string]fakeReply {
	return map[string]fakeReply{
		// 3b F6: referrals ride the RESOLVE response (the resolved version's
		// own set); the detail leg serves latest-version sets and carries a
		// decoy that must never load.
		"/v1/resolve": {http.StatusOK, `{"artifactId":"0192-art","versionId":"0192-ver","version":"1.0.0","digest":"` + testDigest + `","repo":"` + regRepo + `","policyState":"` + policyState + `","referrals":[{"kind":"skill","name":"k8s-basics","version":"1.0.0","digest":"sha256:aa","resolvedDigest":"sha256:bb"}]}`},
		"/v1/artifacts/0192-art": {http.StatusOK, `{"curation":{"status":"none"},"referrals":[` +
			`{"kind":"prompt","name":"decoy-latest-set","version":"9.9.9","digest":"sha256:zz","resolvedDigest":"sha256:dead"}]}`},
		"/v1/artifacts/0192-art/versions/1.0.0/verification": {http.StatusOK,
			`{"cosign":{"status":"verified"},"sbom":{"digest":"sha256:sb"},"provenance":{"status":"verified"},` +
				`"scan":{"critical":0,"high":1,"scanned_at":"2026-11-18T10:00:00Z"}}`},
	}
}

func TestRegistryRecordsCommittedFill(t *testing.T) {
	f := newFakeC2(t, registryReplies("clear"))
	rr, err := NewRegistryRecords(f.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	art, err := rr.Record(context.Background(), "ws-uuid", regRepo, testDigest)
	if err != nil {
		t.Fatal(err)
	}
	if art.PublishState != "committed" || !art.VisibleForDeploy || art.Tombstoned {
		t.Errorf("publish view wrong: %+v", art)
	}
	if art.CosignStatus != "verified" || art.SBOMDigest != "sha256:sb" || art.ProvenanceStatus != "verified" {
		t.Errorf("verification facts wrong: %+v", art)
	}
	if art.Scan.High != 1 || art.Scan.Critical != 0 || art.Scan.ScannedAt != "2026-11-18T10:00:00Z" {
		t.Errorf("scan summary not mapped: %+v", art.Scan)
	}
	if len(art.Referrals) != 1 || art.Referrals[0].Repo != "acme-ns/weftplane/skill/k8s-basics" {
		t.Errorf("referral repo not derived from the C3 path: %+v", art.Referrals)
	}
	// 3b S1 F1: {version} is the semver path param (registry api/openapi.yaml
	// §/versions/{version}/verification), never the version UUID — a UUID
	// here 404s and the verification leg never loads on the wire.
	if !f.saw("/v1/artifacts/0192-art/versions/1.0.0/verification") {
		t.Error("verification leg must address {version} by semver, got no such wire request")
	}
	if art.StaleSeconds != 0 {
		t.Errorf("fresh record carries staleness %d", art.StaleSeconds)
	}
}

// TestRegistryReferralsVersionScoped pins 3b F6 (completes registry F2
// 55bf1c2): a version that recorded no referrals serves an empty set —
// never the latest version's set from the detail leg.
func TestRegistryReferralsVersionScoped(t *testing.T) {
	replies := registryReplies("clear")
	replies["/v1/resolve"] = fakeReply{http.StatusOK,
		`{"artifactId":"0192-art","versionId":"0192-ver","version":"1.0.0","digest":"` + testDigest + `","repo":"` + regRepo + `","policyState":"clear","referrals":[]}`}
	f := newFakeC2(t, replies)
	rr, _ := NewRegistryRecords(f.srv.URL)
	art, err := rr.Record(context.Background(), "ws-uuid", regRepo, testDigest)
	if err != nil {
		t.Fatal(err)
	}
	if len(art.Referrals) != 0 {
		t.Errorf("no-referral version must serve an empty set, got %+v (detail-leg leak)", art.Referrals)
	}
}

// TestRegistryReferralsHostFulRepoStripped pins the lead ruling: host-ful
// repository values strip at ingest, so ns-derived strings (referral
// repos) are canonical from the start.
func TestRegistryReferralsHostFulRepoStripped(t *testing.T) {
	f := newFakeC2(t, registryReplies("clear"))
	rr, _ := NewRegistryRecords(f.srv.URL)
	art, err := rr.Record(context.Background(), "ws-uuid", "ghcr.io/"+regRepo, testDigest)
	if err != nil {
		t.Fatal(err)
	}
	if len(art.Referrals) != 1 || art.Referrals[0].Repo != "acme-ns/weftplane/skill/k8s-basics" {
		t.Errorf("host-ful input must derive bare referral repos, got %+v", art.Referrals)
	}
}

// TestRegistrySubAgentReferralAgentPath pins 3b F7's path shape: a
// subAgent referral resolves to an agent artifact, so its pull/verify repo
// addresses the agent catalog segment, not the referral kind verbatim.
func TestRegistrySubAgentReferralAgentPath(t *testing.T) {
	replies := registryReplies("clear")
	replies["/v1/resolve"] = fakeReply{http.StatusOK,
		`{"artifactId":"0192-art","versionId":"0192-ver","version":"1.0.0","digest":"` + testDigest + `","repo":"` + regRepo + `","policyState":"clear",` +
			`"referrals":[{"kind":"subAgent","name":"planner","version":"1.0.0","digest":"sha256:cc","resolvedDigest":"sha256:dd"}]}`}
	f := newFakeC2(t, replies)
	rr, _ := NewRegistryRecords(f.srv.URL)
	art, err := rr.Record(context.Background(), "ws-uuid", regRepo, testDigest)
	if err != nil {
		t.Fatal(err)
	}
	if len(art.Referrals) != 1 || art.Referrals[0].Repo != "acme-ns/weftplane/agent/planner" {
		t.Errorf("subAgent referral must pull from the agent path, got %+v", art.Referrals)
	}
}

func TestRegistryRecordsPendingTombstonedUnknown(t *testing.T) {
	f := newFakeC2(t, registryReplies("pending"))
	rr, _ := NewRegistryRecords(f.srv.URL)
	art, err := rr.Record(context.Background(), "ws-uuid", regRepo, testDigest)
	if err != nil {
		t.Fatal(err)
	}
	if art.PublishState != "policy-pending" {
		t.Errorf("pending not mapped 1:1: %+v", art)
	}

	tomb := newFakeC2(t, map[string]fakeReply{"/v1/resolve": {http.StatusGone, `{"type":"tombstoned"}`}})
	rr2, _ := NewRegistryRecords(tomb.srv.URL)
	art, err = rr2.Record(context.Background(), "ws-uuid", regRepo, testDigest)
	if err != nil {
		t.Fatal(err)
	}
	if !art.Tombstoned || art.PublishState != "policy-pending" {
		t.Errorf("tombstone view wrong: %+v", art)
	}

	unknown := newFakeC2(t, map[string]fakeReply{"/v1/resolve": {http.StatusNotFound, `{}`}})
	rr3, _ := NewRegistryRecords(unknown.srv.URL)
	art, err = rr3.Record(context.Background(), "ws-uuid", regRepo, testDigest)
	if err != nil {
		t.Fatal(err)
	}
	if art.PublishState != "" || art.Tombstoned || art.Digest != "" {
		t.Errorf("unknown digest must return the empty record, got %+v", art)
	}
}

func TestRegistryRecordsCacheAndUnreachable(t *testing.T) {
	f := newFakeC2(t, registryReplies("clear"))
	rr, _ := NewRegistryRecords(f.srv.URL)
	base := time.Now()
	rr.now = func() time.Time { return base }
	if _, err := rr.Record(context.Background(), "ws-uuid", regRepo, testDigest); err != nil {
		t.Fatal(err)
	}

	// Registry goes down; the cached answer still serves within the 60 s
	// freshness bound, carrying its age as StaleSeconds.
	f.failFast.Store(true)
	rr.now = func() time.Time { return base.Add(30 * time.Second) }
	art, err := rr.Record(context.Background(), "ws-uuid", regRepo, testDigest)
	if err != nil {
		t.Fatalf("fresh cached answer must survive an outage: %v", err)
	}
	if art.StaleSeconds != 30 {
		t.Errorf("StaleSeconds = %d, want 30", art.StaleSeconds)
	}

	// Past the bound the state is unknown (§5.7): error, denyInputsUnavailable.
	rr.now = func() time.Time { return base.Add(90 * time.Second) }
	if _, err := rr.Record(context.Background(), "ws-uuid", regRepo, testDigest); err == nil {
		t.Error("stale cache with an unreachable registry must error (deny)")
	}
}

// TestRegistryRecordsCacheKeysCoordinates pins 3b HIGH-1: the cache keys
// on ALL coordinates, so the same digest under a different workspace is a
// miss, never a cross-workspace record reuse.
func TestRegistryRecordsCacheKeysCoordinates(t *testing.T) {
	f := newFakeC2(t, registryReplies("clear"))
	rr, _ := NewRegistryRecords(f.srv.URL)
	if _, err := rr.Record(context.Background(), "ws-a", regRepo, testDigest); err != nil {
		t.Fatal(err)
	}
	afterA := f.requests.Load()
	if _, err := rr.Record(context.Background(), "ws-b", regRepo, testDigest); err != nil {
		t.Fatal(err)
	}
	if f.requests.Load() == afterA {
		t.Error("second workspace must miss ws-a's cache (coordinate-keyed)")
	}

	// Same coordinates hit the cache: no new requests.
	before := f.requests.Load()
	if _, err := rr.Record(context.Background(), "ws-b", regRepo, testDigest); err != nil {
		t.Fatal(err)
	}
	if f.requests.Load() != before {
		t.Error("same coordinates must hit the cache")
	}
}

// TestRegistryRecordsCacheEvictionFIFO pins the eviction order: entries are capped
// at regCacheMax and the oldest key is evicted FIFO.
func TestRegistryRecordsCacheEvictionFIFO(t *testing.T) {
	f := newFakeC2(t, registryReplies("clear"))
	rr, _ := NewRegistryRecords(f.srv.URL)
	ctx := context.Background()
	first := "sha256:" + strings.Repeat("00", 32)
	if _, err := rr.Record(ctx, "ws", regRepo, first); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= regCacheMax; i++ { // 1024 more keys: the first is evicted
		if _, err := rr.Record(ctx, "ws", regRepo, fmt.Sprintf("sha256:%064x", i)); err != nil {
			t.Fatal(err)
		}
	}
	before := f.requests.Load()
	if _, err := rr.Record(ctx, "ws", regRepo, first); err != nil {
		t.Fatal(err)
	}
	if f.requests.Load() == before {
		t.Error("first key must have been evicted (FIFO cap) and re-fetched")
	}
}

func TestAdmissionWithRealRegistryRecords(t *testing.T) {
	// Run()-level: a policy-pending artifact denies via the baseline with
	// the real C2 client in the loop (§5.7 effect).
	f := newFakeC2(t, registryReplies("pending"))
	rr, err := NewRegistryRecords(f.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.NewEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	store := audit.NewStore()
	g := &Gate{
		Engine: engine,
		Identity: NewStubIdentity(map[string]policy.Identity{
			"alice": {Principal: "0192principal", Workspace: "ws-uuid", Mapped: true},
		}),
		Records:  rr,
		Quotas:   &StubQuota{Quota: policy.Quota{Kind: "releases", Max: 10, Used: 1, StaleSeconds: 5}},
		Verifier: &stubVerifier{res: map[string]verify.Result{testDigest: {Status: verify.StatusVerified, CheckedAt: testNow}}},
		Writer:   store,
		GateSA:   "system:serviceaccount:weftplane-system:weftplane-gate",
	}
	v, err := g.Admit(context.Background(), &Evaluation{
		RequestID: "req-rr", Username: "alice", Operation: "CREATE", Kind: "AgentRelease",
		Subject: audit.Subject{Kind: "AgentRelease", Namespace: "acme", Name: "hello-sre"},
		Repo:    testRepo, Digest: testDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != "deny" || !containsID(v.RuleIDs, policy.RulePublishCommitted) {
		t.Fatalf("want deny naming publish-committed, got %+v", v)
	}
	if !strings.Contains(v.Message, "policy-pending") {
		t.Errorf("deny message should name the publish state: %q", v.Message)
	}
}
