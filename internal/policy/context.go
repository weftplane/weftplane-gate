package policy

import (
	"encoding/json"
	"time"

	"github.com/weftplane/weftplane-gate/internal/verify"
)

// BuiltinSetVersion is the versioned built-in set (§5.3): a fixed,
// documented vocabulary — anything beyond it is out of scope.
const BuiltinSetVersion = "gate.weftplane.io/v1"

// Input staleness bound (§3.3, §5.7): facts older than this are
// unavailable for freshness-sensitive rules.
const MaxStalenessSeconds = 60

// Request is the trimmed admission request (§5.3 request). SpecDigest is
// extracted from the CR spec by the admission layer per kind (spec.artifact.
// digest on AgentRelease, spec.digest on skill/prompt, spec.source.digest on
// MCPArtifact) — the pin annotation exists so policy engines can compare
// without schema awareness (operator §4.6).
type Request struct {
	Operation  string          `json:"operation"`
	Kind       string          `json:"kind"`
	Namespace  string          `json:"namespace"`
	Name       string          `json:"name"`
	Username   string          `json:"username"`
	SpecDigest string          `json:"specDigest"`
	Object     json.RawMessage `json:"object,omitempty"`
}

// Identity is resolved via the Core mapping; unmapped
// identities hit the gate.baseline.identity-mapped deny.
type Identity struct {
	Principal string
	Workspace string
	Roles     []string
	Mapped    bool
}

// Artifact carries the Registry-recorded facts (§5.3). Field names bind to
// Registry columns verbatim: PublishState ← policy_state (the
// view maps clear→committed, pending→policy-pending), CosignStatus ←
// cosign_status, Scan.ScannedAt ← scan_summary.scanned_at. Registry facts
// are corroborating evidence — Gate-local verification is authoritative.
type Artifact struct {
	Type             string     `json:"type"`
	Name             string     `json:"name"`
	Version          string     `json:"version"`
	Digest           string     `json:"digest"`
	Workspace        string     `json:"workspace"`
	Curation         string     `json:"curation"`
	PublishState     string     `json:"publishState"`
	Tombstoned       bool       `json:"tombstoned"`
	VisibleForDeploy bool       `json:"visibleForDeploy"`
	CosignStatus     string     `json:"cosignStatus"`
	SBOMDigest       string     `json:"sbomDigest"`
	ProvenanceStatus string     `json:"provenanceStatus"`
	Scan             Scan       `json:"scan"`
	Referrals        []Referral `json:"referrals"`

	// StaleSeconds is the age of the Registry view feeding these facts.
	StaleSeconds int `json:"-"`
}

// Scan mirrors scan_summary (§5.3 artifact.scan): counts + scanned_at.
type Scan struct {
	Critical  int    `json:"critical"`
	High      int    `json:"high"`
	ScannedAt string `json:"scannedAt"`
}

// Referral is one internal referral on an artifact-bearing CR (§5.8.6).
// Repo is the OCI repository the referred content lives in (from the
// Registry resolve) — additive context the admission layer uses to run
// referral verification.
type Referral struct {
	Kind           string `json:"kind"`
	Name           string `json:"name"`
	ResolvedDigest string `json:"resolvedDigest"`
	Repo           string `json:"repo"`
}

// Quota is the Core-served snapshot; staleness beyond the bound
// denies (§3.3).
type Quota struct {
	Kind         string `json:"kind"`
	Max          int    `json:"max"`
	Used         int    `json:"used"`
	StaleSeconds int    `json:"staleSeconds"`
}

// Inputs is the typed evaluation context assembled per request (§5.3).
type Inputs struct {
	Request  Request
	Identity Identity
	Artifact Artifact
	Quota    Quota
	Now      time.Time
	// EvalPoint is the advisory/authoritative evaluation point (§6.2).
	// Publish pre-checks evaluate publish-point pack rules only: the
	// admission baseline invariants (CR digest pin, Registry publish-state,
	// deploy visibility) describe an existing CR/artifact.
	EvalPoint string

	// VerifyResult is the Gate-local verification of Artifact.Digest;
	// ReferralResults are keyed by resolved digest (§5.8.6).
	VerifyResult    verify.Result
	ReferralResults map[string]verify.Result

	// Sandbox is the namespace-class dimension (OQ-studio-10,
	// design-studio.md §5.3): the subject namespace carries the
	// operator's weftplane.io/sandbox label. The admission layer resolves
	// it from the live Namespace object — never from the request object —
	// and it is read-only classification: it gates exactly the §5.2
	// approval-injection skip; baseline invariants, pack denies, and the
	// default-deny backstop apply unchanged. False when unresolved
	// (fail-closed: an unresolved context is non-sandbox).
	Sandbox bool
}

// pinAnnotations are the accepted digest pins (§5.2.6 digest-pinned;
// operator §4.2). Core and the operator write the "annotations."-prefixed
// key (core internal/kube/kube.go:30, operator api/v1alpha1/common.go:24);
// the bare key is accepted for compatibility with earlier CRs.
var pinAnnotations = []string{"annotations.weftplane.io/digest", "weftplane.io/digest"}

// annotations extracts metadata.annotations from the request object.
func (in *Inputs) annotations() (map[string]string, error) {
	return annotationsOf(in.Request.Object)
}

func annotationsOf(obj json.RawMessage) (map[string]string, error) {
	if len(obj) == 0 {
		return nil, nil
	}
	var parsed struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(obj, &parsed); err != nil {
		return nil, err
	}
	return parsed.Metadata.Annotations, nil
}

// pinPresent reports whether any accepted pin key exists on the object,
// value unvalidated: a present-but-garbage pin must gate (deny), never
// fall through to the DigestlessDefinition exemption.
func pinPresent(obj json.RawMessage) bool {
	anns, err := annotationsOf(obj)
	if err != nil {
		return true
	}
	for _, k := range pinAnnotations {
		if _, ok := anns[k]; ok {
			return true
		}
	}
	return false
}

// DigestlessDefinition is the sanctioned pinless-inline AgentDefinition
// exemption (design-gate amendment 2026-11-20): a definition with no spec
// digest and no pin annotation is not artifact-bearing (§5.1 rule 1
// scopes digest-pinning to artifact-bearing CRs) and the operator's own
// admission applies no digest check to definitions — so the digest and
// registry-view baseline checks skip for it. Identity, quota, referral,
// and policy-pack checks always run; a present pin still gates.
func DigestlessDefinition(kind, specDigest string, obj json.RawMessage) bool {
	return kind == "AgentDefinition" && specDigest == "" && !pinPresent(obj)
}

// DigestlessMCPArtifact mirrors DigestlessDefinition for remote/stdio
// MCPArtifacts (design-gate amendment 2026-11-21): MCPArtifact spec.source
// is exactly one of image | remote | stdio (frozen CRD), and the image
// source's digest is CRD-required — so an MCPArtifact with no spec digest
// is a remote/stdio reference with no OCI artifact to look up (the
// operator's C2a convention: remote/stdio MCPArtifacts are
// annotation-only). The digest and registry-view baseline checks skip for
// it; identity, quota, referral, and policy-pack checks always run. A
// present pin still gates (fail-closed to the pin).
func DigestlessMCPArtifact(kind, specDigest string, obj json.RawMessage) bool {
	return kind == "MCPArtifact" && specDigest == "" && !pinPresent(obj)
}

// DigestlessArtifact reports whether the request is exempt from the
// digest and registry-view baseline checks — the pinless-inline
// AgentDefinition or remote/stdio MCPArtifact exemption.
func DigestlessArtifact(kind, specDigest string, obj json.RawMessage) bool {
	return DigestlessDefinition(kind, specDigest, obj) || DigestlessMCPArtifact(kind, specDigest, obj)
}
