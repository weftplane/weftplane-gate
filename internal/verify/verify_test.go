package verify

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// ociFixture is a minimal distribution-v2 test backend serving one artifact
// (config + layer + manifest by digest) and optional signature attachments.
type ociFixture struct {
	srv      *httptest.Server
	blobs    map[string][]byte // digest -> content
	mans     map[string][]byte // tag-or-digest -> raw manifest
	reqCount int
}

func newOCI(t *testing.T) *ociFixture {
	t.Helper()
	f := &ociFixture{blobs: map[string][]byte{}, mans: map[string][]byte{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
		f.reqCount++
		path := strings.TrimPrefix(r.URL.Path, "/v2/")
		// Split from the right: the repo name contains slashes.
		var kind, ref string
		if i := strings.LastIndex(path, "/manifests/"); i >= 0 {
			kind, ref = "manifests", path[i+len("/manifests/"):]
		} else if i := strings.LastIndex(path, "/blobs/"); i >= 0 {
			kind, ref = "blobs", path[i+len("/blobs/"):]
		} else {
			http.Error(w, "bad path", 404)
			return
		}
		switch kind {
		case "blobs":
			b, ok := f.blobs[ref]
			if !ok {
				http.Error(w, "no blob", 404)
				return
			}
			_, _ = w.Write(b)
		case "manifests":
			b, ok := f.mans[ref]
			if !ok {
				http.Error(w, "no manifest", 404)
				return
			}
			_, _ = w.Write(b)
		default:
			http.Error(w, "bad kind", 404)
		}
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// putBlob stores content and returns its digest.
func (f *ociFixture) putBlob(content []byte) string {
	sum := sha256.Sum256(content)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	f.blobs[digest] = content
	return digest
}

// putManifest stores a raw manifest keyed by digest (and returns it).
func (f *ociFixture) putManifest(raw []byte) string {
	sum := sha256.Sum256(raw)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	f.mans[digest] = raw
	return digest
}

// addArtifact creates a weftplane agent artifact and registers its manifest
// by digest.
func (f *ociFixture) addArtifact(configMediaType string) string {
	config := []byte(`{"artifact":"hello-sre"}`)
	cfgDigest := f.putBlob(config)
	layer := []byte("instructions")
	layerDigest := f.putBlob(layer)
	raw, _ := json.Marshal(map[string]any{
		"config":        map[string]any{"mediaType": configMediaType, "digest": cfgDigest},
		"layers":        []any{map[string]any{"mediaType": "application/vnd.weftplane.blob.v1", "digest": layerDigest}},
		"schemaVersion": 2,
	})
	return f.putManifest(raw)
}

// signBundle produces a v0.3 sigstore bundle over the simple-signing payload
// attesting manifestDigest, signed by a fresh ed25519 key (returned for
// keyring setup).
func signBundle(t *testing.T, manifestDigest string) (bundle []byte, pub ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{
		"critical": map[string]any{"image": map[string]any{"docker-manifest-digest": manifestDigest}},
	})
	env := map[string]any{
		"payloadType": simpleSigningPayloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []any{map[string]any{"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, PAE(simpleSigningPayloadType, payload)))}},
	}
	rawEnv, _ := json.Marshal(env)
	bundle, err = json.Marshal(map[string]any{
		"mediaType":            bundleMediaType,
		"verificationMaterial": map[string]any{"publicKey": map[string]any{"id": "test-key"}},
		"dsseEnvelope":         json.RawMessage(rawEnv),
	})
	if err != nil {
		t.Fatal(err)
	}
	return bundle, pub
}

// attach registers a bundle under the sha256-<hex>.sig referrer tag
// (manifest whose first layer is the bundle blob).
func (f *ociFixture) attach(t *testing.T, manifestDigest string, bundle []byte) {
	t.Helper()
	layerDigest := f.putBlob(bundle)
	raw, _ := json.Marshal(map[string]any{
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": f.putBlob([]byte("{}"))},
		"layers":        []any{map[string]any{"mediaType": "application/vnd.dev.cosign.simplesigning.v1+json", "digest": layerDigest}},
		"schemaVersion": 2,
	})
	tag := "sha256-" + strings.TrimPrefix(manifestDigest, "sha256:") + ".sig"
	f.mans[tag] = raw
}

func keyringPEM(t *testing.T, pub ed25519.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func verifierFor(t *testing.T, f *ociFixture, roots *Roots) *Verifier {
	t.Helper()
	cli, err := NewClient(f.srv.URL, "", "")
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(cli, roots)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func rootsWithKey(t *testing.T, pub ed25519.PublicKey) *Roots {
	t.Helper()
	r, err := LoadRoots(keyringPEM(t, pub), nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestVerifyDigestVerified(t *testing.T) {
	f := newOCI(t)
	digest := f.addArtifact("application/vnd.weftplane.agent.v1+json")
	bundle, pub := signBundle(t, digest)
	f.attach(t, digest, bundle)
	roots := rootsWithKey(t, pub)

	res, err := verifierFor(t, f, roots).VerifyDigest(context.Background(), "acme/agent/hello-sre", digest)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusVerified {
		t.Fatalf("status = %s, want verified (findings: %v)", res.Status, res.Findings)
	}
	if len(res.Findings) != 1 || res.Findings[0] != "operator keyring" {
		t.Errorf("findings = %v", res.Findings)
	}
	if res.CheckedAt == "" {
		t.Error("checkedAt missing")
	}
}

func TestVerifyDigestUnsigned(t *testing.T) {
	f := newOCI(t)
	digest := f.addArtifact("application/vnd.weftplane.agent.v1+json")
	roots := someRoots(t)

	res, err := verifierFor(t, f, roots).VerifyDigest(context.Background(), "acme/agent/hello-sre", digest)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusUnsigned {
		t.Fatalf("status = %s, want unsigned", res.Status)
	}
}

func TestVerifyDigestUntrustedOnDigestMismatch(t *testing.T) {
	f := newOCI(t)
	digest := f.addArtifact("application/vnd.weftplane.agent.v1+json")
	bundle, pub := signBundle(t, "sha256:"+strings.Repeat("0", 64)) // attests a different manifest
	f.attach(t, digest, bundle)
	roots := rootsWithKey(t, pub)

	res, err := verifierFor(t, f, roots).VerifyDigest(context.Background(), "acme/agent/hello-sre", digest)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusUntrusted {
		t.Fatalf("status = %s, want untrusted", res.Status)
	}
	if len(res.Findings) == 0 || !strings.Contains(res.Findings[0], "does not attest") {
		t.Errorf("findings = %v", res.Findings)
	}
}

func TestVerifyDigestWrongConfigMediaType(t *testing.T) {
	f := newOCI(t)
	digest := f.addArtifact("application/vnd.random.vendor.v1+json")
	bundle, pub := signBundle(t, digest)
	f.attach(t, digest, bundle)
	roots := rootsWithKey(t, pub)

	res, err := verifierFor(t, f, roots).VerifyDigest(context.Background(), "acme/agent/hello-sre", digest)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusUntrusted {
		t.Fatalf("status = %s, want untrusted", res.Status)
	}
	if len(res.Findings) == 0 || !strings.Contains(res.Findings[0], "not a weftplane artifact type") {
		t.Errorf("findings = %v", res.Findings)
	}
}

func TestVerifyDigestManifestRehash(t *testing.T) {
	f := newOCI(t)
	digest := f.addArtifact("application/vnd.weftplane.agent.v1+json")
	// Poison the manifest: content no longer hashes to the requested digest.
	poisoned := []byte(`{"config":{"mediaType":"application/vnd.weftplane.agent.v1+json"},"layers":[]}`)
	f.mans[digest] = poisoned
	roots := someRoots(t)

	_, err := verifierFor(t, f, roots).VerifyDigest(context.Background(), "acme/agent/hello-sre", digest)
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("err = %v, want digest mismatch", err)
	}
}

func TestVerifierCache(t *testing.T) {
	f := newOCI(t)
	digest := f.addArtifact("application/vnd.weftplane.agent.v1+json")
	bundle, pub := signBundle(t, digest)
	f.attach(t, digest, bundle)
	roots := rootsWithKey(t, pub)
	v := verifierFor(t, f, roots)
	ctx := context.Background()

	if _, err := v.VerifyDigest(ctx, "acme/agent/hello-sre", digest); err != nil {
		t.Fatal(err)
	}
	before := f.reqCount
	res, err := v.VerifyDigest(ctx, "acme/agent/hello-sre", digest)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusVerified {
		t.Fatalf("cached status = %s", res.Status)
	}
	if f.reqCount != before {
		t.Errorf("cache miss: request count went %d -> %d", before, f.reqCount)
	}
}

func TestVerifyDigestRejectsMalformedDigest(t *testing.T) {
	// F-G1: full-pattern check before cache keys/URL paths (no HTTP round
	// trip — the rejection happens client-side).
	f := newOCI(t)
	roots := someRoots(t)
	for _, bad := range []string{"sha256:" + strings.Repeat("0", 63), "sha256:pipe|collision", "sha256:" + strings.Repeat("A", 64)} {
		if _, err := verifierFor(t, f, roots).VerifyDigest(context.Background(), "acme/agent/hello-sre", bad); err == nil || !strings.Contains(err.Error(), "sha256:[0-9a-f]{64}") {
			t.Errorf("digest %q: err = %v, want pattern rejection", bad, err)
		}
	}
}

func TestLoadRootsRejectsGarbage(t *testing.T) {
	if _, err := LoadRoots([]byte("not pem"), nil, nil, ""); err == nil {
		t.Error("accepted non-PEM keyring")
	}
	if _, err := LoadRoots(nil, nil, nil, "("); err == nil {
		t.Error("accepted invalid identity regexp")
	}
}

// someRoots returns roots with one real key; its identity is irrelevant to
// unsigned/rehash paths.
func someRoots(t *testing.T) *Roots {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return rootsWithKey(t, pub)
}

// signInTotoBundle produces a v0.3 bundle whose DSSE payload is an in-toto
// statement (cosign 3.x shape, F-H) attesting manifestDigest via subject
// digests, signed by a fresh ed25519 key.
func signInTotoBundle(t *testing.T, manifestDigest string) (bundle []byte, pub ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	statement, _ := json.Marshal(map[string]any{
		"_type": "https://in-toto.io/Statement/v1",
		"subject": []any{map[string]any{
			"name":   "acme/weftplane/agent/hello-sre",
			"digest": map[string]string{"sha256": strings.TrimPrefix(manifestDigest, "sha256:")},
		}},
		"predicateType": "https://cosign.sigstore.dev/attestation/v1",
	})
	env := map[string]any{
		"payloadType": inTotoPayloadType,
		"payload":     base64.StdEncoding.EncodeToString(statement),
		"signatures":  []any{map[string]any{"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, PAE(inTotoPayloadType, statement)))}},
	}
	rawEnv, _ := json.Marshal(env)
	bundle, err = json.Marshal(map[string]any{
		"mediaType":            bundleMediaType,
		"verificationMaterial": map[string]any{"publicKey": map[string]any{"id": "test-key"}},
		"dsseEnvelope":         json.RawMessage(rawEnv),
	})
	if err != nil {
		t.Fatal(err)
	}
	return bundle, pub
}

// attachIndex registers a cosign 3.x signature index under the bare
// sha256-<hex> tag: an OCI index whose single child manifest carries the
// bundle as its only layer.
func (f *ociFixture) attachIndex(t *testing.T, manifestDigest string, bundle []byte) {
	t.Helper()
	layerDigest := f.putBlob(bundle)
	child, _ := json.Marshal(map[string]any{
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": f.putBlob([]byte("{}"))},
		"layers":        []any{map[string]any{"mediaType": "application/vnd.dev.cosign.simplesigning.v1+json", "digest": layerDigest}},
		"schemaVersion": 2,
	})
	childDigest := f.putManifest(child)
	idx, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests":     []any{map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": childDigest}},
	})
	f.mans["sha256-"+strings.TrimPrefix(manifestDigest, "sha256:")] = idx
}

func TestVerifyDigestInTotoIndexVerified(t *testing.T) {
	// F-H: cosign 3.x default — an OCI index at sha256-<hex> whose payloads
	// are in-toto statements — verifies like the legacy simple-signing tag.
	f := newOCI(t)
	digest := f.addArtifact("application/vnd.weftplane.agent.v1+json")
	bundle, pub := signInTotoBundle(t, digest)
	f.attachIndex(t, digest, bundle)
	res, err := verifierFor(t, f, rootsWithKey(t, pub)).VerifyDigest(context.Background(), "acme/agent", digest)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusVerified {
		t.Fatalf("want verified via cosign-3.x index, got %+v", res)
	}
}

func TestVerifyDigestInTotoWrongSubject(t *testing.T) {
	f := newOCI(t)
	digest := f.addArtifact("application/vnd.weftplane.agent.v1+json")
	other := "sha256:" + strings.Repeat("ab", 32)
	bundle, pub := signInTotoBundle(t, other)
	f.attachIndex(t, digest, bundle)
	res, err := verifierFor(t, f, rootsWithKey(t, pub)).VerifyDigest(context.Background(), "acme/agent", digest)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusUntrusted {
		t.Fatalf("want untrusted for a statement attesting another digest, got %+v", res)
	}
}

func TestVerifyDigestLegacyAndIndexTagsBothCollected(t *testing.T) {
	// Both tag shapes are consulted; a signature under either verifies.
	f := newOCI(t)
	digest := f.addArtifact("application/vnd.weftplane.agent.v1+json")
	bundle, pub := signBundle(t, digest)
	f.attach(t, digest, bundle)
	f.attachIndex(t, digest, bundle)
	res, err := verifierFor(t, f, rootsWithKey(t, pub)).VerifyDigest(context.Background(), "acme/agent", digest)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusVerified {
		t.Fatalf("want verified with the bundle present under both tags, got %+v", res)
	}
}

// 3b S1 F4: a challenge without scope= still yields a scoped token request
// (the intended repository:<name>:pull pinned from the request path);
// a challenge carrying scope= is forwarded verbatim.
func TestTokenScopePinnedAndForwarded(t *testing.T) {
	var mu sync.Mutex
	var scopes []string
	tokSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		scopes = append(scopes, r.URL.Query().Get("scope"))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"token":"t"}`))
	}))
	defer tokSrv.Close()

	content := []byte("hello")
	sum := sha256.Sum256(content)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t" {
			ch := `Bearer realm="` + tokSrv.URL + `",service="weftplane"`
			if strings.HasPrefix(r.URL.Path, "/v2/two/") {
				ch += `,scope="repository:custom:pull"`
			}
			w.Header().Set("Www-Authenticate", ch)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v2/one/ns/blobs/"+digest || r.URL.Path == "/v2/two/ns/blobs/"+digest {
			_, _ = w.Write(content)
			return
		}
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for _, tc := range []struct{ repo, want string }{
		{"one/ns", "repository:one/ns:pull"},
		{"two/ns", "repository:custom:pull"},
	} {
		c, err := NewClient(srv.URL, "", "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.PullBlob(context.Background(), tc.repo, digest); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(scopes) != 2 {
		t.Fatalf("want two token requests, got %d: %q", len(scopes), scopes)
	}
	if scopes[0] != "repository:one/ns:pull" {
		t.Errorf("scopeless challenge must pin the intended scope, got %q", scopes[0])
	}
	if scopes[1] != "repository:custom:pull" {
		t.Errorf("challenge scope= must be forwarded verbatim, got %q", scopes[1])
	}
}

// 3b S2 F5: host-ful repository values normalize to their bare path,
// including the in-cluster backend service-name host (platform bring-up):
// resolve returns repo values prefixed with the workspace backend host,
// which carries no '.' or port.
func TestBareRepoStripsHostSegment(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"acme/ns", "acme/ns"},
		{"ghcr.io/acme/ns", "acme/ns"},
		{"localhost:5000/acme/ns", "acme/ns"},
		{"localhost/acme/ns", "acme/ns"},
		{"plainname", "plainname"},
		{"ghcr.io", "ghcr.io"},
		{"weftplane-oci/acme/ns", "acme/ns"},
	} {
		if got := BareRepo(tc.in); got != tc.want {
			t.Errorf("BareRepo(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	t.Run("backend host override", func(t *testing.T) {
		t.Setenv("GATE_OCI_HOST", "weftplane-registry")
		if got := BareRepo("weftplane-registry/acme/ns"); got != "acme/ns" {
			t.Errorf("override host not stripped: %q", got)
		}
		if got := BareRepo("weftplane-oci/acme/ns"); got != "weftplane-oci/acme/ns" {
			t.Errorf("default host must survive the override: %q", got)
		}
	})
}

// 3b S2 F5: a host-ful repo pulls the same wire path and requests the same
// token scope as its host-less equivalent; the backend serves only bare
// paths, so any host segment reaching the fetch would fail.
func TestPullNormalizesHostFulRepo(t *testing.T) {
	var mu sync.Mutex
	var scopes []string
	tokSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		scopes = append(scopes, r.URL.Query().Get("scope"))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"token":"t"}`))
	}))
	defer tokSrv.Close()

	content := []byte("hello")
	sum := sha256.Sum256(content)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t" {
			w.Header().Set("Www-Authenticate", `Bearer realm="`+tokSrv.URL+`",service="weftplane"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v2/acme/ns/blobs/"+digest {
			_, _ = w.Write(content)
			return
		}
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for _, repo := range []string{"acme/ns", "ghcr.io/acme/ns", "localhost:5000/acme/ns", "localhost/acme/ns"} {
		c, err := NewClient(srv.URL, "", "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.PullBlob(context.Background(), repo, digest); err != nil {
			t.Fatalf("PullBlob(%q): %v", repo, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for i, want := range []string{
		"repository:acme/ns:pull", "repository:acme/ns:pull",
		"repository:acme/ns:pull", "repository:acme/ns:pull",
	} {
		if i >= len(scopes) {
			t.Fatalf("missing token request %d, got %q", i, scopes)
		}
		if scopes[i] != want {
			t.Errorf("token request %d scope = %q, want %q", i, scopes[i], want)
		}
	}
}
