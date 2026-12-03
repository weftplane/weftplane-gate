package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// ObjectSpecDigest is the §5.6 change_digest: canonical-JSON sha256 of
// the object's SPEC — the identical wire path at bind, decide, and the
// condition writer's live re-eval. The projection is load-bearing: the
// stored CR ≠ the reviewed object (the apiserver adds uid/managedFields/
// status, core stamps its decision-id annotation), so a whole-object
// digest would spuriously supersede every decide against the parked CR.
// spec is stable from review through persist (defaulting is pre-admission),
// and a generation move IS a spec move — a metadata-only change is inert.
//
// Numbers decode via UseNumber: integer specs hash exactly, and a true
// float in the spec fails closed rather than rendering platform-dependently.
func ObjectSpecDigest(obj []byte) (string, error) {
	if len(bytes.TrimSpace(obj)) == 0 {
		return "", errors.New("require-approval verdict without an object to bind")
	}
	dec := json.NewDecoder(bytes.NewReader(obj))
	dec.UseNumber()
	var generic map[string]any
	if err := dec.Decode(&generic); err != nil {
		return "", fmt.Errorf("object is not valid JSON: %w", err)
	}
	spec, ok := generic["spec"]
	if !ok {
		return "", errors.New("object has no spec to bind")
	}
	canonical, err := Canonicalize(spec)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
