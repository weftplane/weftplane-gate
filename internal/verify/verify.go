package verify

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Roots bundles the operator-configured trust anchors (§5.8.1, §7.2): a
// Fulcio root pool, Rekor log public keys, and self-hosted verification
// keys. Air-gapped mode (S6) uses the keyring only — no network. LoadRoots
// attaches the version string (see roots.go).
type Roots struct {
	CertPool  *x509.CertPool
	RekorKeys []crypto.PublicKey
	Keyring   []crypto.PublicKey
	// Identity, if set, is a regexp the signing certificate's SANs must
	// match (§5.8.1 identity allowlist; key-path bundles skip it).
	Identity *regexp.Regexp

	version string
}

// Version identifies the trust anchor set (sha256 over the source PEM).
// Verification results are cached by (digest, roots version), so a roots
// rotation invalidates cached results (§5.8.1).
func (r *Roots) Version() string { return r.version }

// Material is the signature attachment located for a manifest (§5.8.1
// step 1): sigstore bundles from the §7.1 referrer-tag convention, and/or
// legacy payload+signature pairs.
type Material struct {
	Bundles    [][]byte
	Payloads   [][]byte
	Signatures [][]byte
}

// Empty reports whether any signature material is present.
func (m *Material) Empty() bool {
	return m == nil || (len(m.Bundles) == 0 && len(m.Payloads) == 0)
}

type rawCert struct {
	RawBytes []byte `json:"rawBytes"`
}

type rawCertChain struct {
	Certificates []rawCert `json:"certificates"`
}

type rawKeyHint struct {
	ID string `json:"id"`
}

type rawInclusionProof struct {
	LogIndex   uint64   `json:"logIndex"`
	RootHash   []byte   `json:"rootHash"`
	TreeSize   uint64   `json:"treeSize"`
	Hashes     [][]byte `json:"hashes"`
	Checkpoint *struct {
		Envelope string `json:"envelope"`
	} `json:"checkpoint"`
}

type tlogEntry struct {
	LogIndex          uint64             `json:"logIndex"`
	CanonicalizedBody []byte             `json:"canonicalizedBody"`
	InclusionProof    *rawInclusionProof `json:"inclusionProof"`
}

type sigstoreBundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		X509CertificateChain *rawCertChain `json:"x509CertificateChain"`
		PublicKey            *rawKeyHint   `json:"publicKey"`
		TlogEntries          []tlogEntry   `json:"tlogEntries"`
	} `json:"verificationMaterial"`
	DSSEEnvelope dsselEnvelope `json:"dsseEnvelope"`
}

const simpleSigningPayloadType = "application/vnd.dev.cosign.simplesigning.v1+json"

// inTotoPayloadType is the cosign 3.x DSSE payload family (F-H): the
// attestation statement asserts the same fact via its subject digests.
const inTotoPayloadType = "application/vnd.in-toto+json"

const bundleMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"

// Verify runs Gate-local verification (§5.8.1): any bundle or payload+
// signature pair that passes chain (or keyring), payload-digest, and (when
// Rekor keys are configured) tlog checks yields verified. Material present
// but failing is untrusted — a recorded fact, never silently dropped.
func Verify(m *Material, manifestDigest string, roots *Roots) (status string, findings []string) {
	if m.Empty() {
		return StatusUnsigned, nil
	}
	var notes []string
	for _, raw := range m.Bundles {
		if st, note := verifyBundle(raw, manifestDigest, roots); st == StatusVerified {
			return StatusVerified, []string{note}
		} else if note != "" {
			notes = append(notes, note)
		}
	}
	for i, payload := range m.Payloads {
		if i >= len(m.Signatures) {
			break
		}
		if !payloadAttests(payload, manifestDigest) {
			notes = append(notes, "signed payload does not attest the manifest digest")
			continue
		}
		for _, key := range roots.Keyring {
			if err := verifySignature(key, m.Signatures[i], PAE(simpleSigningPayloadType, payload)); err == nil {
				return StatusVerified, []string{"operator keyring"}
			}
		}
		notes = append(notes, "payload+signature did not verify against the keyring")
	}
	if len(notes) == 0 {
		notes = []string{"no signature material could be evaluated"}
	}
	return StatusUntrusted, notes
}

func verifyBundle(raw []byte, manifestDigest string, roots *Roots) (string, string) {
	var bundle sigstoreBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return StatusUntrusted, "bundle is not valid JSON: " + err.Error()
	}
	if bundle.MediaType != bundleMediaType {
		return StatusUntrusted, fmt.Sprintf("unsupported bundle mediaType %q", bundle.MediaType)
	}
	switch bundle.DSSEEnvelope.PayloadType {
	case simpleSigningPayloadType, inTotoPayloadType:
	default:
		return StatusUntrusted, fmt.Sprintf("unsupported DSSE payloadType %q", bundle.DSSEEnvelope.PayloadType)
	}
	var note string
	var payload []byte
	switch {
	case bundle.VerificationMaterial.X509CertificateChain != nil && len(bundle.VerificationMaterial.X509CertificateChain.Certificates) > 0:
		leaf, err := verifyChain(bundle.VerificationMaterial.X509CertificateChain.Certificates, roots)
		if err != nil {
			return StatusUntrusted, "certificate chain: " + err.Error()
		}
		payload, err = verifyDSSE(&bundle.DSSEEnvelope, leaf.PublicKey)
		if err != nil {
			return StatusUntrusted, "dsse: " + err.Error()
		}
		note = "chain to configured root"
	case bundle.VerificationMaterial.PublicKey != nil:
		if len(roots.Keyring) == 0 {
			return StatusUntrusted, "bundle carries a key hint but no keyring is configured"
		}
		// Try-all semantics: any keyring key may be the signer
		// (multi-key operators).
		var err error
		for _, key := range roots.Keyring {
			payload, err = verifyDSSE(&bundle.DSSEEnvelope, key)
			if err == nil {
				break
			}
		}
		if err != nil {
			return StatusUntrusted, "dsse: bundle signature did not verify against any keyring key"
		}
		note = "operator keyring"
	default:
		return StatusUntrusted, "bundle has neither a certificate chain nor a key hint"
	}
	if !payloadAttests(payload, manifestDigest) {
		return StatusUntrusted, fmt.Sprintf("signed payload does not attest the manifest digest %s", manifestDigest)
	}
	if err := verifyTlog(bundle.VerificationMaterial.TlogEntries, roots); err != nil {
		return StatusUntrusted, "transparency log: " + err.Error()
	}
	return StatusVerified, note
}

// verifyChain validates leaf→(intermediates)→configured root and, when set,
// the SAN identity allowlist.
func verifyChain(certs []rawCert, roots *Roots) (*x509.Certificate, error) {
	if roots.CertPool == nil {
		return nil, errors.New("no certificate roots configured")
	}
	parsed := make([]*x509.Certificate, 0, len(certs))
	for _, c := range certs {
		cert, err := x509.ParseCertificate(c.RawBytes)
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, cert)
	}
	leaf := parsed[0]
	intermediates := x509.NewCertPool()
	for _, c := range parsed[1:] {
		intermediates.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots.CertPool,
		Intermediates: intermediates,
		CurrentTime:   time.Now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, err
	}
	if roots.Identity != nil && !identityMatches(leaf, roots.Identity) {
		return nil, fmt.Errorf("signer identity %q does not match the allowlist", identityString(leaf))
	}
	return leaf, nil
}

func identityMatches(cert *x509.Certificate, re *regexp.Regexp) bool {
	for _, dns := range cert.DNSNames {
		if re.MatchString(dns) {
			return true
		}
	}
	for _, email := range cert.EmailAddresses {
		if re.MatchString(email) {
			return true
		}
	}
	for _, uri := range cert.URIs {
		if re.MatchString(uri.String()) {
			return true
		}
	}
	return false
}

func identityString(cert *x509.Certificate) string {
	if len(cert.DNSNames) > 0 {
		return cert.DNSNames[0]
	}
	if len(cert.EmailAddresses) > 0 {
		return cert.EmailAddresses[0]
	}
	return cert.Subject.String()
}

// verifyTlog checks the inclusion proofs; when Rekor keys are configured,
// at least one valid proof is required (§5.8.1). With no Rekor keys
// configured (air-gapped deployments), tlog checking is skipped.
func verifyTlog(entries []tlogEntry, roots *Roots) error {
	if len(roots.RekorKeys) == 0 {
		return nil
	}
	if len(entries) == 0 {
		return errors.New("no transparency log entries and Rekor keys are configured")
	}
	for _, e := range entries {
		if e.InclusionProof == nil || e.InclusionProof.Checkpoint == nil {
			continue
		}
		size, root, err := verifyCheckpoint(e.InclusionProof.Checkpoint.Envelope, roots.RekorKeys)
		if err != nil {
			return err
		}
		computed, err := verifyInclusion(leafHash(e.CanonicalizedBody), e.InclusionProof.LogIndex, e.InclusionProof.TreeSize, e.InclusionProof.Hashes)
		if err != nil {
			return err
		}
		if size < e.InclusionProof.TreeSize {
			return errors.New("checkpoint tree size predates the proof")
		}
		if !equalBytes(computed, root) {
			return errors.New("inclusion proof root does not match the checkpoint")
		}
		return nil
	}
	return errors.New("no inclusion proof present")
}

// payloadAttests checks §5.8.1 step 3 for both accepted payload families
// (F-H): the simple-signing payload must carry
// critical.image.docker-manifest-digest equal to the manifest digest; the
// cosign 3.x in-toto statement must carry a subject whose sha256 digest is
// the manifest digest. Both assert the same fact.
func payloadAttests(payload []byte, manifestDigest string) bool {
	var ss struct {
		Critical struct {
			Image struct {
				DockerManifestDigest string `json:"docker-manifest-digest"`
			} `json:"image"`
		} `json:"critical"`
	}
	if err := json.Unmarshal(payload, &ss); err == nil && ss.Critical.Image.DockerManifestDigest != "" {
		return manifestDigest != "" && ss.Critical.Image.DockerManifestDigest == manifestDigest
	}
	var st struct {
		Subject []struct {
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	if err := json.Unmarshal(payload, &st); err != nil {
		return false
	}
	want := strings.TrimPrefix(manifestDigest, "sha256:")
	for _, s := range st.Subject {
		if s.Digest["sha256"] == want {
			return true
		}
	}
	return false
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
