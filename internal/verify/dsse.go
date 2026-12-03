package verify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// Verification statuses (§5.8 evidence vocabulary; the same enum shape as
// the Registry's recorded cosign_status).
const (
	StatusVerified  = "verified"
	StatusUntrusted = "untrusted"
	StatusUnsigned  = "unsigned"
	StatusError     = "error"
)

// DSSE envelope per io.intoto.Envelope; signatures are base64 (standard or
// URL-safe, per the DSSE spec).
type dsselEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []dsseSignature `json:"signatures"`
}

type dsseSignature struct {
	Sig   string `json:"sig"`
	KeyID string `json:"keyid,omitempty"`
}

// PAE is the DSSE pre-authentication encoding:
// "DSSEv1" SP LEN(type) SP type SP LEN(payload) SP payload.
func PAE(payloadType string, payload []byte) []byte {
	out := []byte("DSSEv1 ")
	out = append(out, []byte(fmt.Sprintf("%d", len(payloadType)))...)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = append(out, []byte(fmt.Sprintf("%d", len(payload)))...)
	out = append(out, ' ')
	return append(out, payload...)
}

// verifyDSSE checks that exactly one signature in the envelope verifies
// against key. Returns the payload bytes on success.
func verifyDSSE(env *dsselEnvelope, key crypto.PublicKey) ([]byte, error) {
	if len(env.Signatures) != 1 {
		return nil, fmt.Errorf("bundle DSSE envelopes must carry exactly one signature, got %d", len(env.Signatures))
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		payload, err = base64.URLEncoding.DecodeString(env.Payload)
		if err != nil {
			return nil, errors.New("bundle payload is not base64")
		}
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		sig, err = base64.URLEncoding.DecodeString(env.Signatures[0].Sig)
		if err != nil {
			return nil, errors.New("bundle signature is not base64")
		}
	}
	if err := verifySignature(key, sig, PAE(env.PayloadType, payload)); err != nil {
		return nil, err
	}
	return payload, nil
}

// verifySignature checks sig over message for the key's algorithm. Cosign
// uses ECDSA-P256 (ASN.1 DER) or Ed25519; RSA-SHA256 is accepted for
// self-hosted keys.
func verifySignature(key crypto.PublicKey, sig, message []byte) error {
	switch k := key.(type) {
	case ed25519.PublicKey:
		if len(sig) != ed25519.SignatureSize {
			return errors.New("ed25519 signature size mismatch")
		}
		if !ed25519.Verify(k, message, sig) {
			return errors.New("ed25519 signature mismatch")
		}
		return nil
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(message)
		if !ecdsa.VerifyASN1(k, digest[:], sig) {
			return errors.New("ecdsa signature mismatch")
		}
		return nil
	case *rsa.PublicKey:
		digest := sha256.Sum256(message)
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig); err != nil {
			return errors.New("rsa signature mismatch")
		}
		return nil
	default:
		return fmt.Errorf("unsupported key type %T", key)
	}
}
