package admission

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

// The namespace-class dimension (OQ-studio-10, design-studio.md §5.3):
// admission requests landing in namespaces the operator labeled
// weftplane.io/sandbox=true evaluate under a sandbox context — baseline
// rules enforced, approval workflows skipped (the workload is ephemeral
// and non-production). The class is resolved from the live Namespace
// object, never from the request object a caller supplies, so a
// workload-side label cannot induce the skip; an unresolved context is
// non-sandbox (fail-closed), leaving the approval flow untouched.

// SandboxNamespaceLabel is the label key the Operator's controller stamps
// on the namespaces it provisions for SandboxRun CRs (design-studio.md
// §5.1/§5.6). The value must be exactly "true"; anything else is not a
// sandbox.
const SandboxNamespaceLabel = "weftplane.io/sandbox"

// NamespaceSource resolves the sandbox class for a subject namespace.
// Implementations must fail closed: an unresolvable namespace is
// non-sandbox, never sandbox.
type NamespaceSource interface {
	Sandbox(ctx context.Context, namespace string) (bool, error)
}

// KubeNamespaces resolves the class from the live Namespace object
// in-cluster — a kubecond-style hand-rolled REST client (no client-go).
type KubeNamespaces struct {
	base   string
	token  string
	client *http.Client
}

// NewKubeNamespaces points the source at an API server. caPEM may be
// empty only when the endpoint is plain HTTP (tests).
func NewKubeNamespaces(base, token string, caPEM []byte) (*KubeNamespaces, error) {
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("service-account CA bundle carries no PEM certificates")
		}
		tlsConf.RootCAs = pool
	}
	return &KubeNamespaces{
		base:   strings.TrimRight(base, "/"),
		token:  token,
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConf}},
	}, nil
}

// InClusterNamespaces builds the source from pod service-account
// credentials.
func InClusterNamespaces() (*KubeNamespaces, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT_HTTPS")
	if host == "" || port == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST/PORT_HTTPS unset: not running in-cluster")
	}
	token, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		return nil, fmt.Errorf("service-account token: %w", err)
	}
	caPEM, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
	if err != nil {
		return nil, fmt.Errorf("service-account CA: %w", err)
	}
	return NewKubeNamespaces("https://"+net.JoinHostPort(host, port), strings.TrimSpace(string(token)), caPEM)
}

// nsLabelRe guards the URL path: a namespace is a DNS-1123 label, so a
// violation means a corrupted evaluation subject — refused before any
// HTTP call (mirrors the kubecond subject guard, batch-2 LOW-3).
var nsLabelRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// maxNamespaceResponseBytes bounds the namespace GET body; the object
// ceiling is ~1.5MiB, so 2MiB covers every real namespace with headroom.
const maxNamespaceResponseBytes = 2 << 20

// Sandbox reports whether the namespace carries the operator's sandbox
// label. A missing namespace is an answer, not an outage — not a sandbox
// (an advisory pre-check may name a sandbox provisioned after the eval);
// transport/auth/decode failures error and the caller stays non-sandbox.
func (k *KubeNamespaces) Sandbox(ctx context.Context, namespace string) (bool, error) {
	if len(namespace) > 63 || !nsLabelRe.MatchString(namespace) {
		return false, fmt.Errorf("namespace %q is not a valid DNS-1123 label", namespace)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.base+"/api/v1/namespaces/"+namespace, nil)
	if err != nil {
		return false, err
	}
	if k.token != "" {
		req.Header.Set("Authorization", "Bearer "+k.token)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("namespace class lookup %s: status %d", namespace, resp.StatusCode)
	}
	var parsed struct {
		Metadata struct {
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxNamespaceResponseBytes)).Decode(&parsed); err != nil {
		return false, fmt.Errorf("namespace %s: %w", namespace, err)
	}
	return parsed.Metadata.Labels[SandboxNamespaceLabel] == "true", nil
}
