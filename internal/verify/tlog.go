package verify

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// verifyInclusion recomputes the merkle root from a leaf hash and an audit
// path, per RFC 9162 §2.1.3.2 (H(0x01 || left || right) interior, sha256).
func verifyInclusion(leafHash []byte, index, treeSize uint64, path [][]byte) ([]byte, error) {
	if index >= treeSize {
		return nil, errors.New("leaf index out of range for tree size")
	}
	if len(leafHash) != sha256.Size {
		return nil, errors.New("leaf hash must be sha256-sized")
	}
	fn, sn := index, treeSize-1
	result := append([]byte(nil), leafHash...)
	for _, p := range path {
		if sn == 0 {
			return nil, errors.New("inclusion proof too long")
		}
		if fn%2 == 1 || fn == sn {
			result = hashChildren(p, result)
			if fn%2 == 0 {
				for {
					fn >>= 1
					sn >>= 1
					if sn == 0 || sn%2 == 1 {
						break
					}
				}
			}
		} else {
			result = hashChildren(result, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return nil, errors.New("inclusion proof too short")
	}
	return result, nil
}

func hashChildren(left, right []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// leafHash is the merkle leaf: SHA256(0x00 || canonical entry body).
func leafHash(canonicalBody []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(canonicalBody)
	return h.Sum(nil)
}

// verifyCheckpoint parses a tlog-checkpoint note (note format: note text,
// blank line, em-dash signature lines) and verifies the signature with the
// trusted log key, returning the signed tree size and root hash.
func verifyCheckpoint(envelope string, logKeys []crypto.PublicKey) (treeSize uint64, rootHash []byte, err error) {
	if len(logKeys) == 0 {
		return 0, nil, errors.New("no trusted rekor keys configured")
	}
	lines := strings.Split(envelope, "\n")
	if len(lines) < 4 {
		return 0, nil, errors.New("checkpoint too short")
	}
	var signed []string
	var sigs []string
	for _, line := range lines {
		if strings.HasPrefix(line, "—") {
			sigs = append(sigs, line)
			continue
		}
		if line == "" && len(sigs) == 0 {
			continue
		}
		if len(sigs) == 0 {
			signed = append(signed, line)
		}
	}
	if len(signed) < 3 || len(sigs) == 0 {
		return 0, nil, errors.New("checkpoint missing body or signatures")
	}
	// The signature covers the note text including its final newline but
	// not the separating blank line.
	signedText := strings.Join(signed, "\n") + "\n"
	size, err := strconv.ParseUint(strings.TrimSpace(signed[1]), 10, 64)
	if err != nil {
		return 0, nil, fmt.Errorf("checkpoint tree size: %w", err)
	}
	rootB64 := strings.TrimSpace(signed[2])
	rootB64 = strings.TrimPrefix(rootB64, "sha256:")
	root, err := base64.StdEncoding.DecodeString(rootB64)
	if err != nil {
		root, err = base64.URLEncoding.DecodeString(rootB64)
		if err != nil {
			return 0, nil, errors.New("checkpoint root hash is not base64")
		}
	}
	var lastErr error
	for _, line := range sigs {
		fields := strings.Fields(strings.TrimPrefix(line, "—"))
		if len(fields) < 2 {
			continue
		}
		sig, err := base64.StdEncoding.DecodeString(fields[len(fields)-1])
		if err != nil {
			lastErr = err
			continue
		}
		for _, k := range logKeys {
			if err := verifySignature(k, sig, []byte(signedText)); err == nil {
				return size, root, nil
			} else {
				lastErr = err
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("checkpoint has no valid signature lines")
	}
	return 0, nil, fmt.Errorf("checkpoint signature: %w", lastErr)
}
