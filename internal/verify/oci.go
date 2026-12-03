package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// ErrNotFound distinguishes a missing manifest/blob from transport failure.
var ErrNotFound = errors.New("oci: not found")

// Client is a minimal OCI distribution client (§5.8.1): manifest-by-digest
// pulls with content re-verification, and cosign bundle fetches via the
// sha256-<hex>.sig referrer-tag convention (design-registry.md §7.1).
//
// The negotiated bearer token lives on the Client behind a mutex — the
// authTransport installed at construction reads it per request, so a
// concurrent 401 re-negotiation never mutates the shared http.Client
// (review N-G2). Token requests follow the challenge realm verbatim:
// Gate's egress allowlisting (§7.2 gate→registry:9443) must include the
// realm host the backend advertises, since credential scope assumes that
// host is reachable.
type Client struct {
	base     string // no trailing slash; scheme included
	user     string
	password string
	http     *http.Client

	tokenMu sync.Mutex
	token   string
}

func (c *Client) currentToken() string {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	return c.token
}

func (c *Client) setToken(tok string) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	c.token = tok
}

// NewClient builds a client for a distribution v2 endpoint. Insecure
// (http://) endpoints are the T0 development profile — callers must set
// the base URL explicitly to http.
func NewClient(baseURL, user, password string) (*Client, error) {
	if baseURL == "" {
		return nil, errors.New("oci: empty base URL")
	}
	baseURL = strings.TrimSuffix(baseURL, "/")
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		return nil, fmt.Errorf("oci: base URL must be http(s): %q", baseURL)
	}
	c := &Client{base: baseURL, user: user, password: password}
	c.http = &http.Client{Timeout: 10 * time.Second, Transport: &authTransport{token: c.currentToken}}
	return c, nil
}

type manifest struct {
	Config struct {
		MediaType string `json:"mediaType"`
	} `json:"config"`
	Layers []struct {
		Digest string `json:"digest"`
	} `json:"layers"`
}

// PullManifestByDigest fetches the manifest by digest, re-hashes the bytes
// (content-addressed trust — the backend returning wrong bytes is a hard
// failure), and parses config/layers.
func (c *Client) PullManifestByDigest(ctx context.Context, repo, digest string) (*manifest, error) {
	raw, err := c.get(ctx, fmt.Sprintf("/v2/%s/manifests/%s", BareRepo(repo), digest),
		"application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	got := "sha256:" + hex.EncodeToString(sum[:])
	if got != digest {
		return nil, fmt.Errorf("blob digest mismatch: have %s, backend returned content hashing to %s", digest, got)
	}
	var mf manifest
	if err := json.Unmarshal(raw, &mf); err != nil {
		return nil, fmt.Errorf("oci: manifest %s is not valid JSON: %w", digest, err)
	}
	return &mf, nil
}

// FetchBundle resolves the cosign attachment conventions (F-H): the legacy
// tag sha256-<hex>.sig (image manifest; layers are bundle JSON) and the
// cosign 3.x shape — an OCI index at sha256-<hex> whose child manifests
// carry the payload layers. Every located layer blob is returned as an
// independent bundle candidate; found=false is the honest "no signature
// attachment" fact. The OCI referrers API is a documented non-goal: the
// tag-index form covers cosign 2.x/3.x pushes, and a referrers fallback
// would need identical trust anchoring.
func (c *Client) FetchBundle(ctx context.Context, repo, manifestDigest string) (bundles [][]byte, found bool, err error) {
	if !strings.HasPrefix(manifestDigest, "sha256:") {
		return nil, false, errors.New("oci: manifest digest must be sha256")
	}
	hexDigest := strings.TrimPrefix(manifestDigest, "sha256:")
	for _, tag := range []string{"sha256-" + hexDigest + ".sig", "sha256-" + hexDigest} {
		got, err := c.fetchTag(ctx, repo, tag)
		if err != nil {
			return nil, false, err
		}
		bundles = append(bundles, got...)
	}
	return bundles, len(bundles) > 0, nil
}

// fetchTag pulls one attachment tag and returns its layer blobs. A plain
// image manifest contributes its layers; an OCI index (cosign 3.x) pulls
// each child manifest by re-hashed digest and contributes the child's
// layers (content-addressed trust at every hop).
func (c *Client) fetchTag(ctx context.Context, repo, tag string) ([][]byte, error) {
	accept := "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, " +
		"application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"
	raw, err := c.get(ctx, fmt.Sprintf("/v2/%s/manifests/%s", BareRepo(repo), tag), accept)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var probe struct {
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("oci: signature manifest %s is not valid JSON: %w", tag, err)
	}
	var out [][]byte
	if len(probe.Manifests) > 0 {
		for _, child := range probe.Manifests {
			mf, err := c.PullManifestByDigest(ctx, repo, child.Digest)
			if err != nil {
				return nil, err
			}
			for _, l := range mf.Layers {
				b, err := c.PullBlob(ctx, repo, l.Digest)
				if err != nil {
					return nil, err
				}
				out = append(out, b)
			}
		}
		return out, nil
	}
	for _, l := range probe.Layers {
		b, err := c.PullBlob(ctx, repo, l.Digest)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// PullBlob fetches a blob by digest with re-hash verification.
func (c *Client) PullBlob(ctx context.Context, repo, digest string) ([]byte, error) {
	raw, err := c.get(ctx, fmt.Sprintf("/v2/%s/blobs/%s", BareRepo(repo), digest), "")
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	got := "sha256:" + hex.EncodeToString(sum[:])
	if got != digest {
		return nil, fmt.Errorf("blob digest mismatch: have %s, backend returned content hashing to %s", digest, got)
	}
	return raw, nil
}

func (c *Client) get(ctx context.Context, path, accept string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if c.user != "" || c.password != "" {
		req.SetBasicAuth(c.user, c.password)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		if err := c.authorize(ctx, resp.Header.Get("Www-Authenticate"), intendedScope(path)); err != nil {
			return nil, err
		}
		resp, err = c.http.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, ErrNotFound
	default:
		return nil, fmt.Errorf("oci: GET %s returned %d", path, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

// intendedScope derives repository:<name>:pull from a /v2/ request path.
func intendedScope(path string) string {
	rest := strings.TrimPrefix(path, "/v2/")
	for _, seg := range []string{"/manifests/", "/blobs/"} {
		if i := strings.Index(rest, seg); i > 0 {
			return "repository:" + rest[:i] + ":pull"
		}
	}
	return ""
}

// BareRepo strips a leading registry-host segment — contains '.' or ':',
// or is "localhost" — from repository values that carry one (S2 F5): the
// canonical repo form everywhere, so host-ful CR values and derived
// strings never diverge from bare ones. Bare inputs pass through unchanged.
//
// A leading segment matching the in-cluster backend service name is also
// stripped: the Registry's resolve returns repo values prefixed with the
// workspace backend host (e.g. "weftplane-oci/ns/..."), which carries no
// '.' or port and would otherwise be mistaken for a repo path segment.
func BareRepo(repo string) string {
	first, rest, ok := strings.Cut(repo, "/")
	if !ok || rest == "" {
		return repo
	}
	if strings.ContainsAny(first, ".:") || first == "localhost" || first == backendHost() {
		return rest
	}
	return repo
}

// backendHost is the OCI backend service name to strip from repo values
// (GATE_OCI_HOST overrides; default is the in-cluster distribution
// service).
func backendHost() string {
	if h := os.Getenv("GATE_OCI_HOST"); h != "" {
		return h
	}
	return "weftplane-oci"
}

// authorize performs the minimal Bearer-token dance for a challenge
// carrying realm= and service=; static credentials authenticate the token
// request. The challenge's scope= (repository:<name>:pull for the request
// that just 401'd) is forwarded; a challenge without one gets fallback,
// the intended scope derived from the request path — registries requiring
// a scope reject scopeless token requests.
func (c *Client) authorize(ctx context.Context, challenge, fallback string) error {
	const prefix = `bearer `
	if !strings.HasPrefix(strings.ToLower(challenge), prefix) {
		return fmt.Errorf("oci: unsupported auth challenge %q", challenge)
	}
	fields := parseChallenge(challenge[len(prefix):])
	realm := fields["realm"]
	if realm == "" {
		return errors.New("oci: bearer challenge without realm")
	}
	tokenURL := realm + "?service=" + url.QueryEscape(fields["service"])
	scope := fields["scope"]
	if scope == "" {
		scope = fallback
	}
	if scope != "" {
		tokenURL += "&scope=" + url.QueryEscape(scope)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenURL, nil)
	if err != nil {
		return err
	}
	if c.user != "" || c.password != "" {
		req.SetBasicAuth(c.user, c.password)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oci: token request returned %d", resp.StatusCode)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return err
	}
	bearer := tok.Token
	if bearer == "" {
		bearer = tok.AccessToken
	}
	if bearer == "" {
		return errors.New("oci: token response carried no token")
	}
	c.setToken(bearer)
	return nil
}

// parseChallenge parses comma-separated key="value" challenge fields.
func parseChallenge(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		out[k] = strings.Trim(v, `"`)
	}
	return out
}

// authTransport injects the Client's current bearer token on every request;
// the token accessor is mutex-guarded, so re-negotiation is race-free.
type authTransport struct {
	token func() string
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if tok := t.token(); tok != "" {
		clone.Header.Set("Authorization", "Bearer "+tok)
	}
	return http.DefaultTransport.RoundTrip(clone)
}
