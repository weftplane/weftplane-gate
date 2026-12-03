package main

import (
	"context"
	"errors"
	"os"

	"github.com/weftplane/weftplane-gate/internal/verify"
)

// loadRoots reads the operator trust material from file paths (chart
// secret volumes, §5.8.1/§7.2): WEFTPLANE_GATE_KEYRING / _REKOR / _FULCIO
// plus the optional _IDENTITY_ALLOWLIST regexp.
func loadRoots() (*verify.Roots, error) {
	keyring := readPEM("WEFTPLANE_GATE_KEYRING")
	rekor := readPEM("WEFTPLANE_GATE_REKOR")
	fulcio := readPEM("WEFTPLANE_GATE_FULCIO")
	if len(keyring) == 0 && len(rekor) == 0 && len(fulcio) == 0 {
		return nil, errors.New("no roots configured (WEFTPLANE_GATE_KEYRING/REKOR/FULCIO)")
	}
	return verify.LoadRoots(keyring, rekor, fulcio, os.Getenv("WEFTPLANE_GATE_IDENTITY_ALLOWLIST"))
}

func readPEM(env string) []byte {
	path := os.Getenv(env)
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return raw
}

// verifyFor builds the Gate-local verifier against the OCI backend
// (digest pulls, §7.2 egress).
func verifyFor(roots *verify.Roots) (*verify.Verifier, error) {
	backend := os.Getenv("WEFTPLANE_GATE_OCI_BACKEND")
	if backend == "" {
		return nil, errors.New("WEFTPLANE_GATE_OCI_BACKEND not set")
	}
	cli, err := verify.NewClient(backend, os.Getenv("WEFTPLANE_GATE_OCI_USER"), os.Getenv("WEFTPLANE_GATE_OCI_PASSWORD"))
	if err != nil {
		return nil, err
	}
	return verify.NewVerifier(cli, roots)
}

// failingVerifier is the no-backend posture: verification cannot run, so
// dependent rules are unevaluated => deny (fail-closed, §3.3).
type failingVerifier struct{}

func (failingVerifier) VerifyDigest(context.Context, string, string) (verify.Result, error) {
	return verify.Result{}, errors.New("oci backend not configured")
}
