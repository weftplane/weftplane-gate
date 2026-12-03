package admission

import (
	"context"
	"sync"

	"github.com/weftplane/weftplane-gate/internal/policy"
)

// Stub sources are in-memory stand-ins for the Core
// identity/quota clients and the Registry C2 record reads so tests and local
// development can drive the full run() path; the interfaces do not move.

// StubIdentity maps a fixed table of principals; unknown principals resolve
// unmapped so the baseline identity-mapped deny is exercised.
type StubIdentity struct {
	mu   sync.RWMutex
	byID map[string]policy.Identity
}

func NewStubIdentity(byID map[string]policy.Identity) *StubIdentity {
	return &StubIdentity{byID: byID}
}

func (s *StubIdentity) Resolve(_ context.Context, principal string) (policy.Identity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if id, ok := s.byID[principal]; ok {
		return id, nil
	}
	return policy.Identity{Principal: principal}, nil
}

// StubRecords serves preloaded Registry records keyed "workspace|repo|digest".
type StubRecords struct {
	mu       sync.RWMutex
	byKey    map[string]policy.Artifact
	failWith error
}

func NewStubRecords(byKey map[string]policy.Artifact) *StubRecords {
	return &StubRecords{byKey: byKey}
}

// FailWith forces every lookup to error (input-unavailability tests).
func (s *StubRecords) FailWith(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failWith = err
}

func (s *StubRecords) Record(_ context.Context, workspace, repo, digest string) (policy.Artifact, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.failWith != nil {
		return policy.Artifact{}, s.failWith
	}
	if art, ok := s.byKey[workspace+"|"+repo+"|"+digest]; ok {
		return art, nil
	}
	// Unknown to the view: empty record drives the baseline unknown-digest
	// denies (§5.7 fail-closed).
	return policy.Artifact{}, nil
}

// StubQuota models Core's quota seam: one configured snapshot for its own
// dimension; any other kind is CodeNotFound = ErrNoQuota (the unbounded
// pass), matching CoreQuotas' wire behavior. Asked records the dimensions
// requested, so tests can pin that the gate never asks for an empty kind.
type StubQuota struct {
	Quota policy.Quota
	Asked []string
}

func (s *StubQuota) Snapshot(_ context.Context, _, _ string, kind string) (policy.Quota, error) {
	s.Asked = append(s.Asked, kind)
	if kind != s.Quota.Kind {
		return policy.Quota{}, ErrNoQuota
	}
	return s.Quota, nil
}
