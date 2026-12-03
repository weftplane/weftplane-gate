package verify

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
)

// LoadRoots parses the operator-configured trust material (§5.8.1, §7.2):
// keyringPEM and rekorPEM hold PUBLIC KEY blocks (self-hosted verification
// keys and Rekor log keys); fulcioPEM holds CERTIFICATE blocks for the root
// pool. identity is an optional SAN allowlist regexp. Roots arrive as
// read-only secret volumes — never via the Kubernetes API (§7.1).
func LoadRoots(keyringPEM, rekorPEM, fulcioPEM []byte, identity string) (*Roots, error) {
	r := &Roots{}
	for _, spec := range []struct {
		pem  []byte
		dst  *[]crypto.PublicKey
		what string
	}{
		{keyringPEM, &r.Keyring, "keyring"},
		{rekorPEM, &r.RekorKeys, "rekor"},
	} {
		if len(spec.pem) == 0 {
			continue
		}
		keys, err := parsePublicKeys(spec.pem)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", spec.what, err)
		}
		*spec.dst = keys
	}
	if len(fulcioPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(fulcioPEM) {
			return nil, errors.New("fulcio: no CERTIFICATE blocks could be parsed")
		}
		r.CertPool = pool
	}
	if identity != "" {
		re, err := regexp.Compile(identity)
		if err != nil {
			return nil, fmt.Errorf("identity allowlist: %w", err)
		}
		r.Identity = re
	}
	h := sha256.New()
	h.Write(keyringPEM)
	h.Write(rekorPEM)
	h.Write(fulcioPEM)
	h.Write([]byte(identity))
	r.version = fmt.Sprintf("%x", h.Sum(nil))
	return r, nil
}

func parsePublicKeys(pemBytes []byte) ([]crypto.PublicKey, error) {
	var keys []crypto.PublicKey
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" {
			continue
		}
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, errors.New("no PUBLIC KEY blocks found")
	}
	return keys, nil
}
