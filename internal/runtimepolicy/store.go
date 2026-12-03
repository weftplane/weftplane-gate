package runtimepolicy

import (
	"context"
	"fmt"
	"sync"
)

// Map is the in-memory compiled-document source (§5.9): docs keyed by the
// CR-observed artifact pin. Replicas compile independently from the same
// decision rows — no replica-to-replica sync. Implements Source.
//
// The pin is not CR-unique: two AgentReleases may share one artifact
// digest. Such a pin is DENIED on collision (a differing-subject Claim
// marks it collided → Get ErrNotFound): any served document would bind a
// wrong releaseRef and
// workspace to one of the subjects, so an ambiguous pin refuses for
// every claimant and the gateway fails closed at policy-unavailable.
//
// Sandbox-class documents (§5.10) live in a separate partition: a
// definition digest may be shared by unbounded runs, so no claim/collision
// semantics apply and the shared production ledger is never touched.
// Production always wins the key — a production install deletes the
// sandbox shadow, and a production-collided digest refuses for everyone.
type Map struct {
	mu          sync.RWMutex
	docs        map[string][]byte
	owners      map[string]string
	collided    map[string]bool
	sandboxDocs map[string][]byte
}

func NewMap() *Map {
	return &Map{docs: map[string][]byte{}, owners: map[string]string{}, collided: map[string]bool{}, sandboxDocs: map[string][]byte{}}
}

// Get serves the current document for a pin; an absent OR ambiguous pin
// is ErrNotFound — the Gateway negative-caches the miss and denies
// policy-unavailable. Production documents shadow the sandbox partition.
func (m *Map) Get(_ context.Context, releaseDigest string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.collided[releaseDigest] {
		return nil, ErrNotFound
	}
	doc, ok := m.docs[releaseDigest]
	if !ok {
		doc, ok = m.sandboxDocs[releaseDigest]
		if !ok {
			return nil, ErrNotFound
		}
	}
	return doc, nil
}

// Put installs the current document version for a pin (compile-at-allow:
// the latest admission outcome wins — the ratified upsert semantic).
// subject is the release identity "namespace/name" the doc was compiled
// for; a pin Put under a second distinct subject marks the pin collided.
func (m *Map) Put(releaseDigest string, doc []byte, subject string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if prev, ok := m.owners[releaseDigest]; ok && prev != subject {
		m.collided[releaseDigest] = true
	} else if !ok {
		m.owners[releaseDigest] = subject
	}
	m.docs[releaseDigest] = doc
	delete(m.sandboxDocs, releaseDigest)
}

// GetSandbox serves ONLY the sandbox partition. The run-lease path
// (RunLeaseDocs) uses it so a definition digest a production release
// also pins can never hand the production document to a run: production
// owns the shared key (Put deletes the sandbox shadow), so a digest
// production has claimed is simply absent here — fail-closed, per the
// production-wins rule.
func (m *Map) GetSandbox(releaseDigest string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	doc, ok := m.sandboxDocs[releaseDigest]
	if !ok {
		return nil, ErrNotFound
	}
	return doc, nil
}

// PutSandbox installs a sandbox-class document. It never claims: the
// owners/collided ledger is production-only, so sandbox compiles — any
// number of them, on any digest — cannot mark a production pin ambiguous
// (the F-1 guarantee). Content is a pure function of the definition
// bytes plus provenance, so last-wins is the same upsert semantic as
// production.
func (m *Map) PutSandbox(releaseDigest string, doc []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sandboxDocs[releaseDigest] = doc
}

// Claim registers subject as a compiler of the pin and reports whether
// the pin may serve: false once more than one distinct release has
// claimed it (the pin refuses for every claimant from then on —
// including documents installed before the second claim). The single
// chokepoint for both compile-at-allow and boot hydrate.
func (m *Map) Claim(releaseDigest, subject string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if prev, ok := m.owners[releaseDigest]; ok && prev != subject {
		m.collided[releaseDigest] = true
		return false
	}
	if !m.collided[releaseDigest] {
		m.owners[releaseDigest] = subject
	}
	return !m.collided[releaseDigest]
}

// Reset wipes the map — half of Refresh. Callers recompile immediately
// after (activation invalidation is never a window with no source; it is
// a window serving the PREVIOUS set or NotFound).
func (m *Map) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.docs = map[string][]byte{}
	m.owners = map[string]string{}
	m.collided = map[string]bool{}
	m.sandboxDocs = map[string][]byte{}
}

// AllowRow is one boot-recompile input: the newest allow decision per
// (subject, artifact pin) under the active policy set.
type AllowRow struct {
	SubjectKind    string
	SubjectNS      string
	SubjectName    string
	ArtifactDigest string
	DecisionID     string
	PolicySetHash  []byte
	WorkspaceID    string
}

// Hydrate compiles every allow row into m. Rows are the durable decision
// chain's latest allows under the ACTIVE set — the map is the projection,
// the chain is the source of truth. Returns the number of documents
// installed. Rows are the CALLER's AgentRelease-filtered view (cmd/gate);
// an out-of-scope row reaching here fails loudly via Compile's refusal —
// the backstop the boot path relies on.
//
// Each row claims its pin through the same chokepoint as
// compile-at-allow, so a pin claimed by two distinct releases refuses
// for every claimant — restart-stable, no per-field stripping.
func Hydrate(m *Map, allows []AllowRow) (int, error) {
	n := 0
	for _, r := range allows {
		if !m.Claim(r.ArtifactDigest, r.SubjectNS+"/"+r.SubjectName) {
			continue
		}
		doc, err := Compile(CompileInput{
			SubjectKind:   r.SubjectKind,
			Namespace:     r.SubjectNS,
			Name:          r.SubjectName,
			ArtifactPin:   r.ArtifactDigest,
			PolicySetHash: "sha256:" + fmt.Sprintf("%x", r.PolicySetHash),
			DecisionID:    r.DecisionID,
			Workspace:     r.WorkspaceID,
		})
		if err != nil {
			return n, fmt.Errorf("runtimepolicy: hydrate %s/%s: %w", r.SubjectNS, r.SubjectName, err)
		}
		m.Put(r.ArtifactDigest, doc, r.SubjectNS+"/"+r.SubjectName)
		n++
	}
	return n, nil
}
