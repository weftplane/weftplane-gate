package policy

import (
	"fmt"

	"github.com/weftplane/weftplane-gate/internal/verify"
)

// Baseline rule IDs (§5.2.6): non-disableable, enforced in every mode
// incl. lite, reported as deny causes. default-deny is not pre-evaluated —
// it is the combinator's else-branch (§5.2).
const (
	RuleDigestPinned      = "gate.baseline.digest-pinned"
	RulePublishCommitted  = "gate.baseline.publish-committed"
	RuleNotTombstoned     = "gate.baseline.not-tombstoned"
	RuleDeployVisible     = "gate.baseline.deploy-visible"
	RuleQuotaWithin       = "gate.baseline.quota-within"
	RuleReferralsVerified = "gate.baseline.referrals-verified"
	RuleIdentityMapped    = "gate.baseline.identity-mapped"
	RuleDefaultDeny       = "gate.baseline.default-deny"
)

// BaselineDenial pairs the rule ID with the input-unavailability or policy
// cause (§5.2: every deny carries at least one rule ID or explicit cause).
type BaselineDenial struct {
	RuleID string `json:"ruleId"`
	Cause  string `json:"cause"`
}

// internalReferralKinds are the internal referral kinds subject to
// Gate-local verification (§5.8.6); tool referrals pinned sha256:external
// are exempt (no content to verify).
var internalReferralKinds = map[string]bool{"skill": true, "prompt": true, "mcp": true, "subAgent": true}

// EvaluateBaseline runs the §5.2.6 invariants in flow order (§6.2:
// identity first). An empty result means the baseline passed.
func EvaluateBaseline(in *Inputs) []BaselineDenial {
	var out []BaselineDenial
	add := func(ruleID, format string, args ...any) {
		out = append(out, BaselineDenial{RuleID: ruleID, Cause: fmt.Sprintf(format, args...)})
	}

	// identity-mapped.
	if !in.Identity.Mapped {
		add(RuleIdentityMapped, "admission identity %q not resolved via the Core mapping", in.Identity.Principal)
	}

	// digest-pinned (§5.1 rule 1, operator §4.2). Pinless-inline
	// AgentDefinitions and remote/stdio MCPArtifacts are exempt
	// (digestlessArtifact).
	if !digestlessArtifact(in) && !digestPinned(in) {
		if in.Request.SpecDigest == "" {
			add(RuleDigestPinned, "no spec digest present on the request")
		} else {
			add(RuleDigestPinned, "spec digest does not equal the annotations.weftplane.io/digest (or legacy weftplane.io/digest) pin")
		}
	}

	// Registry-view-backed checks run under the same fail-closed bounds
	// (§5.7): unknown digest or stale view denies all three (§5.7 gap:
	// "no optimistically allow unpublished digests path"). Skipped for
	// digestless definitions and remote/stdio MCPArtifacts — there is no
	// artifact to look up.
	if !digestlessArtifact(in) {
		digest := in.Artifact.Digest
		viewKnown := digest != "" &&
			in.Artifact.PublishState != "" &&
			in.Artifact.StaleSeconds <= MaxStalenessSeconds

		// publish-committed (S-core-1.1, §5.7).
		if !viewKnown {
			add(RulePublishCommitted, "artifact digest unknown or stale in the Registry view (staleSeconds=%d)", in.Artifact.StaleSeconds)
		} else if in.Artifact.PublishState != "committed" {
			add(RulePublishCommitted, "publish state is %q, not committed", in.Artifact.PublishState)
		}

		// not-tombstoned (§5.1 rule 2).
		if !viewKnown {
			add(RuleNotTombstoned, "tombstone state unknown: Registry view unavailable")
		} else if in.Artifact.Tombstoned {
			add(RuleNotTombstoned, "digest is tombstoned in the Registry catalog")
		}

		// deploy-visible.
		if !viewKnown {
			add(RuleDeployVisible, "visibility unknown: Registry view unavailable")
		} else if !in.Artifact.VisibleForDeploy {
			add(RuleDeployVisible, "caller's workspace may not deploy the artifact (own ∪ grant deploy ∪ verified/featured)")
		}
	}

	// quota-within, fail-closed on staleness/absence.
	if in.Quota.Kind == "" {
		add(RuleQuotaWithin, "quota snapshot unavailable")
	} else if in.Quota.StaleSeconds > MaxStalenessSeconds {
		add(RuleQuotaWithin, "quota snapshot stale (%ds > %ds)", in.Quota.StaleSeconds, MaxStalenessSeconds)
	} else if in.Quota.Used >= in.Quota.Max {
		add(RuleQuotaWithin, "quota %s exhausted (%d/%d)", in.Quota.Kind, in.Quota.Used, in.Quota.Max)
	}

	// referrals-verified (S-gate-1.1): every internal referral passes
	// Gate-local cosign verification at admission of the referencing CR.
	for _, ref := range in.Artifact.Referrals {
		if !internalReferralKinds[ref.Kind] {
			continue
		}
		if ref.ResolvedDigest == "sha256:external" {
			continue
		}
		res, ok := in.ReferralResults[ref.ResolvedDigest]
		if !ok {
			add(RuleReferralsVerified, "referral %s/%s (%s): verification unevaluated — no result for resolved digest", ref.Kind, ref.Name, ref.ResolvedDigest)
			continue
		}
		if res.Status != verify.StatusVerified {
			add(RuleReferralsVerified, "referral %s/%s (%s): signature status %q", ref.Kind, ref.Name, ref.ResolvedDigest, res.Status)
		}
	}

	return out
}
