package runtimepolicy

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"github.com/weftplane/weftplane-gate/internal/gatev1"
	"github.com/weftplane/weftplane-gate/internal/peerctx"
)

type fakeSource struct {
	doc []byte
	err error
}

func (f fakeSource) Get(context.Context, string) ([]byte, error) { return f.doc, f.err }

func get(t *testing.T, s *Server, principal string, digest string) (*connect.Response[gatev1.RuntimePolicyGetResponse], error) {
	t.Helper()
	ctx := context.Background()
	if principal != "" {
		ctx = peerctx.WithIdentity(ctx, principal)
	}
	return s.Get(ctx, connect.NewRequest(&gatev1.RuntimePolicyGetRequest{ReleaseDigest: digest}))
}

func TestGetRefusesWithoutIdentity(t *testing.T) {
	// No TLS extraction upstream (plain httptest without the middleware):
	// fail-closed even though an allowlist exists.
	s := NewServer(NotFoundSource{}, []string{"sa/gateway"}, slog.Default())
	if _, err := get(t, s, "", "sha256:aa"); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("got %v want PermissionDenied", err)
	}
}

func TestGetRefusesNonAllowlistedPrincipal(t *testing.T) {
	s := NewServer(NotFoundSource{}, []string{"sa/gateway"}, slog.Default())
	for _, principal := range []string{"sa/other", "SA/GATEWAY", " sa/gateway", "sa/gateway "} {
		if _, err := get(t, s, principal, "sha256:aa"); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("principal %q: got %v want PermissionDenied (byte-exact allowlist)", principal, err)
		}
	}
}

func TestGetRefusesEmptyAllowlist(t *testing.T) {
	s := NewServer(NotFoundSource{}, nil, slog.Default())
	if _, err := get(t, s, "sa/gateway", "sha256:aa"); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("got %v want PermissionDenied", err)
	}
}

func TestNewServerDropsEmptyEntries(t *testing.T) {
	// A trailing comma in GATE_POLICY_CLIENTS must not mint an empty
	// allowlist key — latent cert-less authz behind a check reorder.
	s := NewServer(NotFoundSource{}, strings.Split("sa/gateway,", ","), slog.Default())
	if s.allow[""] {
		t.Fatal("an empty env entry must not become an allowlist key")
	}
	if !s.allow["sa/gateway"] || len(s.allow) != 1 {
		t.Fatalf("parse wrong: %v", s.allow)
	}
}

func TestGetNotFoundUntilCompilation(t *testing.T) {
	// Batch-1 posture: the allowlisted principal reaches a live route, and
	// every digest misses — the Gateway negative-caches and denies.
	s := NewServer(NotFoundSource{}, []string{"sa/gateway"}, slog.Default())
	if _, err := get(t, s, "sa/gateway", "sha256:aa"); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("got %v want NotFound", err)
	}
}

func TestGetRequiresDigest(t *testing.T) {
	s := NewServer(NotFoundSource{}, []string{"sa/gateway"}, slog.Default())
	if _, err := get(t, s, "sa/gateway", ""); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("got %v want InvalidArgument", err)
	}
}

func TestGetServesWrapper(t *testing.T) {
	doc := []byte(`{"schema":"wfpolicy/v1","releaseDigest":"sha256:aa"}`)
	s := NewServer(fakeSource{doc: doc}, []string{"sa/gateway"}, slog.Default())
	res, err := get(t, s, "sa/gateway", "sha256:aa")
	if err != nil {
		t.Fatal(err)
	}
	if res.Msg.GetSchema() != Schema {
		t.Errorf("schema %q want %q", res.Msg.GetSchema(), Schema)
	}
	if string(res.Msg.GetDocument()) != string(doc) {
		t.Errorf("document %q want %q", res.Msg.GetDocument(), doc)
	}
}

func TestGetInternalOnSourceError(t *testing.T) {
	s := NewServer(fakeSource{err: errors.New("boom")}, []string{"sa/gateway"}, slog.Default())
	if _, err := get(t, s, "sa/gateway", "sha256:aa"); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("got %v want Internal", err)
	}
}
