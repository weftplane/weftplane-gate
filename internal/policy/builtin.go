package policy

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/functions"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"

	"github.com/weftplane/weftplane-gate/internal/verify"
)

// MaxRuleCost bounds per-rule evaluation compute (§7.3 cost budget); a
// program exceeding it errors => the rule is unevaluated => deny.
const MaxRuleCost = 100_000

// pinRe is the sha256:<64 hex> digest format.
var pinRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// NewEnv returns the CEL environment declaring exactly the lite built-in set
// (§5.3, set gate.weftplane.io/v1) plus the typed context variables. Unknown
// built-ins or functions are compile errors (never silently false).
func NewEnv() (*cel.Env, error) {
	return cel.NewEnv(
		cel.Variable("request", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("artifact", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("quota", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("now", cel.TimestampType),
		cel.Function("wp.digestPinned",
			cel.Overload("wp.digestPinned", []*cel.Type{}, cel.BoolType, cel.LateFunctionBinding())),
		cel.Function("wp.publishCommitted",
			cel.Overload("wp.publishCommitted", []*cel.Type{}, cel.BoolType, cel.LateFunctionBinding())),
		cel.Function("wp.deployVisible",
			cel.Overload("wp.deployVisible", []*cel.Type{}, cel.BoolType, cel.LateFunctionBinding())),
		cel.Function("wp.signatureVerified",
			cel.Overload("wp.signatureVerified", []*cel.Type{}, cel.BoolType, cel.LateFunctionBinding())),
		cel.Function("wp.sbomPresent",
			cel.Overload("wp.sbomPresent", []*cel.Type{}, cel.BoolType, cel.LateFunctionBinding())),
		cel.Function("wp.scanFresh",
			cel.Overload("wp.scanFresh", []*cel.Type{cel.StringType}, cel.BoolType, cel.LateFunctionBinding())),
		cel.Function("wp.vulnsBelow",
			cel.Overload("wp.vulnsBelow", []*cel.Type{cel.StringType, cel.IntType}, cel.BoolType, cel.LateFunctionBinding())),
		cel.Function("wp.quotaWithin",
			cel.Overload("wp.quotaWithin", []*cel.Type{cel.StringType}, cel.BoolType, cel.LateFunctionBinding())),
	)
}

// funcs builds the per-request late-bound implementations (§5.3): closures
// over the resolved Inputs, bound for a single evaluation via FunctionVars.
// A built-in that cannot produce a truth value returns a CEL error — its
// rule becomes unevaluated => deny (fail-closed).
func (in *Inputs) funcs() map[string]functions.LateBoundOp {
	return map[string]functions.LateBoundOp{
		"wp.digestPinned": func(string, ...ref.Val) ref.Val {
			return types.Bool(digestPinned(in))
		},
		"wp.publishCommitted": func(string, ...ref.Val) ref.Val {
			return types.Bool(in.Artifact.PublishState == "committed")
		},
		"wp.deployVisible": func(string, ...ref.Val) ref.Val {
			return types.Bool(in.Artifact.VisibleForDeploy)
		},
		"wp.signatureVerified": func(string, ...ref.Val) ref.Val {
			// Gate-local verification only; Registry
			// cosignStatus is corroborating evidence. A verification that
			// could not run (error/absent) makes the rule unevaluated =>
			// deny naming it; unsigned/untrusted are definite
			// false, not errors.
			switch in.VerifyResult.Status {
			case verify.StatusVerified:
				return types.True
			case verify.StatusUnsigned, verify.StatusUntrusted:
				return types.False
			default:
				return types.NewErr("wp.signatureVerified: verification unavailable (status %q)", in.VerifyResult.Status)
			}
		},
		"wp.sbomPresent": func(string, ...ref.Val) ref.Val {
			return types.Bool(in.Artifact.SBOMDigest != "")
		},
		"wp.scanFresh": func(_ string, args ...ref.Val) ref.Val {
			maxAge, err := asString(args[0], "maxAge")
			if err != nil {
				return types.NewErr("%s", err)
			}
			d, err := time.ParseDuration(maxAge)
			if err != nil {
				return types.NewErr("wp.scanFresh: invalid maxAge %q", maxAge)
			}
			scannedAt, err := in.scanTime()
			if err != nil {
				return types.NewErr("%s", err)
			}
			return types.Bool(in.Now.Sub(scannedAt) <= d)
		},
		"wp.vulnsBelow": func(_ string, args ...ref.Val) ref.Val {
			severity, err := asString(args[0], "severity")
			if err != nil {
				return types.NewErr("%s", err)
			}
			max, ok := args[1].(types.Int)
			if !ok {
				return types.NewErr("wp.vulnsBelow: max must be an int")
			}
			counts, err := in.scanCounts()
			if err != nil {
				return types.NewErr("%s", err)
			}
			switch severity {
			case "critical":
				return types.Bool(counts.critical <= int64(max))
			case "high":
				return types.Bool(counts.high <= int64(max))
			default:
				return types.NewErr("wp.vulnsBelow: severity must be critical or high, got %q", severity)
			}
		},
		"wp.quotaWithin": func(_ string, args ...ref.Val) ref.Val {
			kind, err := asString(args[0], "kind")
			if err != nil {
				return types.NewErr("%s", err)
			}
			if in.Quota.Kind != kind {
				return types.NewErr("wp.quotaWithin: no quota snapshot for kind %q", kind)
			}
			if in.Quota.StaleSeconds > MaxStalenessSeconds {
				// Fail-closed on staleness: stale quota can never
				// satisfy a rule.
				return types.Bool(false)
			}
			return types.Bool(in.Quota.Used < in.Quota.Max)
		},
	}
}

// vars builds the typed context activation (§5.3 request/artifact/quota/now).
func (in *Inputs) vars() (map[string]any, error) {
	obj := map[string]any{}
	if len(in.Request.Object) > 0 {
		if err := json.Unmarshal(in.Request.Object, &obj); err != nil {
			return nil, fmt.Errorf("request.object: %w", err)
		}
	}
	artifact, err := toJSONMap(in.Artifact)
	if err != nil {
		return nil, err
	}
	quota, err := toJSONMap(in.Quota)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"request": map[string]any{
			"operation": in.Request.Operation,
			"kind":      in.Request.Kind,
			"namespace": in.Request.Namespace,
			"name":      in.Request.Name,
			"username":  in.Request.Username,
			"object":    obj,
		},
		"artifact": artifact,
		"quota":    quota,
		"now":      in.Now,
	}, nil
}

func toJSONMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	m := map[string]any{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func asString(v ref.Val, what string) (string, error) {
	s, ok := v.(types.String)
	if !ok {
		return "", fmt.Errorf("%s must be a string", what)
	}
	return string(s), nil
}

// scanCounts is the parsed scan summary; missing/invalid scan data is an
// error so the calling rule is unevaluated => deny ("not yet
// scanned" denies unless a pack explicitly opts out).
func (in *Inputs) scanCounts() (scanCounts_, error) {
	if strings.TrimSpace(in.Artifact.Scan.ScannedAt) == "" {
		return scanCounts_{}, fmt.Errorf("artifact has no scan result (not yet scanned)")
	}
	return scanCounts_{critical: int64(in.Artifact.Scan.Critical), high: int64(in.Artifact.Scan.High)}, nil
}

type scanCounts_ struct {
	critical, high int64
}

func (in *Inputs) scanTime() (time.Time, error) {
	if strings.TrimSpace(in.Artifact.Scan.ScannedAt) == "" {
		return time.Time{}, fmt.Errorf("artifact has no scan result (not yet scanned)")
	}
	t, err := time.Parse(time.RFC3339, in.Artifact.Scan.ScannedAt)
	if err != nil {
		return time.Time{}, fmt.Errorf("scan timestamp: %w", err)
	}
	if t.IsZero() {
		return time.Time{}, fmt.Errorf("artifact has no scan result (not yet scanned)")
	}
	return t, nil
}

// digestPinned: spec digest present, sha256: format, and equal to a pin
// annotation — the canonical "annotations."-prefixed key (what Core and
// the operator write) or the legacy bare key (§5.2.6 digest-pinned, §5.3).
func digestPinned(in *Inputs) bool {
	if !pinRe.MatchString(in.Request.SpecDigest) {
		return false
	}
	anns, err := in.annotations()
	if err != nil {
		return false
	}
	for _, k := range pinAnnotations {
		if v, ok := anns[k]; ok && v == in.Request.SpecDigest {
			return true
		}
	}
	return false
}

// digestlessArtifact narrows the pinless-inline exemptions
// (DigestlessDefinition, DigestlessMCPArtifact) to the resolved Inputs.
func digestlessArtifact(in *Inputs) bool {
	return DigestlessDefinition(in.Request.Kind, in.Request.SpecDigest, in.Request.Object) ||
		DigestlessMCPArtifact(in.Request.Kind, in.Request.SpecDigest, in.Request.Object)
}
