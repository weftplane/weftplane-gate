package runtimepolicy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The run-lease resolution path (RC-10 ruling): a run-generation policy
// key rides the run's SandboxRun CR to its definition digest, and is
// served from the sandbox partition ONLY — never a production document.
// The served copy is re-bound to the REQUESTED key: the gateway's client
// and cache re-validate the response against the requested digest, which
// for a run lease is the lease generation, not the sha256.

const (
	testRunID  = "0194a2f0-1111-7000-8000-000000000001"
	testDigest = "sha256:" + "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	prodDigest = "sha256:" + "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
)

// sandboxDocBody compiles the fixture the way CompileSandbox does: the
// releaseDigest field embeds the partition key (the definition digest).
func sandboxDocBody(digest string) []byte {
	return []byte(`{"schema":"wfpolicy/v1","releaseDigest":"` + digest + `","routing":{"mode":"direct"}}`)
}

// docField pulls one top-level field out of a served document.
func docField(t *testing.T, doc []byte, field string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(doc, &m); err != nil {
		t.Fatalf("served doc is not a JSON object: %v", err)
	}
	v, _ := m[field].(string)
	return v
}

// fakeAPI stands in for the kube-apiserver's sandboxruns GET, counting
// hits so the tests can pin the one-GET-per-run bound. crJSON == ""
// answers 404 (no such CR).
func fakeAPI(t *testing.T, crJSON string, hits *int) *SandboxRuns {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/apis/agents.weftplane.io/v1alpha1/namespaces/"+SandboxSystemNamespace+"/sandboxruns/", func(w http.ResponseWriter, r *http.Request) {
		*hits++
		if crJSON == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(crJSON))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	runs, err := NewSandboxRuns(srv.URL, "", nil)
	if err != nil {
		t.Fatalf("NewSandboxRuns: %v", err)
	}
	return runs
}

func crBody(digest string) string {
	return `{"apiVersion":"agents.weftplane.io/v1alpha1","kind":"SandboxRun",` +
		`"metadata":{"name":"sbx-` + testRunID + `"},` +
		`"spec":{"definitionDigest":"` + digest + `"}}`
}

func TestRunLease_ResolvesThroughTheCR(t *testing.T) {
	hits := 0
	runs := fakeAPI(t, crBody(testDigest), &hits)
	m := NewMap()
	m.PutSandbox(testDigest, sandboxDocBody(testDigest))

	doc, err := NewRunLeaseDocs(m, runs, nil).Get(context.Background(), "run:"+testRunID)
	if err != nil {
		t.Fatalf("run-lease Get: %v", err)
	}
	if got := docField(t, doc, "releaseDigest"); got != "run:"+testRunID {
		t.Fatalf("served doc binds %q, want the requested run key", got)
	}
	if got := docField(t, doc, "schema"); got != "wfpolicy/v1" {
		t.Fatalf("content lost in the re-bind: schema %q", got)
	}
	if hits != 1 {
		t.Fatalf("kube GETs = %d, want exactly 1", hits)
	}
}

func TestRunLease_MissingCRDenied(t *testing.T) {
	hits := 0
	runs := fakeAPI(t, "", &hits)
	m := NewMap()
	m.PutSandbox(testDigest, sandboxDocBody(testDigest)) // a compiled doc exists — the CR is what's missing

	_, err := NewRunLeaseDocs(m, runs, nil).Get(context.Background(), "run:"+testRunID)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound for an absent CR, got %v", err)
	}
}

func TestRunLease_GraderSuffixResolvesIdentically(t *testing.T) {
	// The judge lease's slot is "run:<id>/grader:<gid>" — and an EMPTY
	// gid ("run:<id>/grader:") is the minted form when the origin
	// carries no grader. Both strip to the same runId (one cache entry,
	// one kube GET), but each served copy binds to its OWN requested key.
	hits := 0
	runs := fakeAPI(t, crBody(testDigest), &hits)
	m := NewMap()
	m.PutSandbox(testDigest, sandboxDocBody(testDigest))
	src := NewRunLeaseDocs(m, runs, nil)

	doc, err := src.Get(context.Background(), "run:"+testRunID+"/grader:llm-judge")
	if err != nil {
		t.Fatalf("grader-suffix Get: %v", err)
	}
	if got := docField(t, doc, "releaseDigest"); got != "run:"+testRunID+"/grader:llm-judge" {
		t.Fatalf("grader-form doc binds %q, want the full requested key", got)
	}
	if hits != 1 {
		t.Fatalf("kube GETs = %d, want exactly 1", hits)
	}

	doc2, err := src.Get(context.Background(), "run:"+testRunID+"/grader:")
	if err != nil {
		t.Fatalf("empty-grader Get: %v", err)
	}
	if got := docField(t, doc2, "releaseDigest"); got != "run:"+testRunID+"/grader:" {
		t.Fatalf("empty-grader doc binds %q, want the requested key", got)
	}
	if hits != 1 {
		t.Fatalf("kube GETs after both forms = %d, want 1 (write-once spec)", hits)
	}
}

func TestRunLease_CacheHitDoesNotReGET(t *testing.T) {
	hits := 0
	runs := fakeAPI(t, crBody(testDigest), &hits)
	m := NewMap()
	m.PutSandbox(testDigest, sandboxDocBody(testDigest))
	src := NewRunLeaseDocs(m, runs, nil)

	for i := 0; i < 5; i++ {
		if _, err := src.Get(context.Background(), "run:"+testRunID); err != nil {
			t.Fatalf("Get %d: %v", i, err)
		}
	}
	if hits != 1 {
		t.Fatalf("kube GETs = %d after 5 Gets, want 1 (spec is write-once)", hits)
	}
}

func TestRunLease_NeverServesAProductionDoc(t *testing.T) {
	// A production release pins the SAME definition digest: Put claims
	// the key and deletes the sandbox shadow. The run's CR still
	// resolves to that digest, but the run-id key must deny — never
	// hand the production document to a run.
	hits := 0
	runs := fakeAPI(t, crBody(testDigest), &hits)
	m := NewMap()
	m.PutSandbox(testDigest, sandboxDocBody(testDigest))
	m.Put(testDigest, []byte(`{"schema":"wfpolicy/v1","releaseDigest":"`+testDigest+`","routing":{"mode":"compiled"}}`), "prod-ns/prod-release")

	_, err := NewRunLeaseDocs(m, runs, nil).Get(context.Background(), "run:"+testRunID)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound when production owns the digest, got %v", err)
	}
	// The digest-shaped key keeps serving production — unchanged path.
	doc, err := m.Get(context.Background(), testDigest)
	if err != nil {
		t.Fatalf("production lookup changed: %v", err)
	}
	var dm map[string]any
	if err := json.Unmarshal(doc, &dm); err != nil {
		t.Fatalf("production doc not JSON: %v", err)
	}
	if routing, _ := dm["routing"].(map[string]any); routing["mode"] != "compiled" {
		t.Fatalf("production lookup changed: %s", doc)
	}
}

func TestRunLease_EmptyDigestDenied(t *testing.T) {
	hits := 0
	runs := fakeAPI(t, crBody(""), &hits)
	m := NewMap()

	_, err := NewRunLeaseDocs(m, runs, nil).Get(context.Background(), "run:"+testRunID)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound for an empty definitionDigest, got %v", err)
	}
}

func TestRunLease_MalformedKeyDeniedWithoutAWireCall(t *testing.T) {
	hits := 0
	runs := fakeAPI(t, crBody(testDigest), &hits)
	m := NewMap()

	for _, key := range []string{"run:", "run:not-a-uuid", "run:/grader:llm-judge"} {
		if _, err := NewRunLeaseDocs(m, runs, nil).Get(context.Background(), key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("key %q: want ErrNotFound, got %v", key, err)
		}
	}
	if hits != 0 {
		t.Fatalf("malformed keys must not reach the API server, got %d GETs", hits)
	}
}

func TestRunLease_DigestKeysPassThrough(t *testing.T) {
	hits := 0
	runs := fakeAPI(t, crBody(testDigest), &hits)
	m := NewMap()
	m.Put(prodDigest, []byte(`{"schema":"wfpolicy/v1","releaseDigest":"`+prodDigest+`","routing":{"mode":"compiled"}}`), "prod-ns/prod-release")

	doc, err := NewRunLeaseDocs(m, runs, nil).Get(context.Background(), prodDigest)
	if err != nil {
		t.Fatalf("digest key pass-through broken: %v", err)
	}
	if got := docField(t, doc, "releaseDigest"); got != prodDigest {
		t.Fatalf("digest-key doc binds %q, want the untouched compile", got)
	}
	if hits != 0 {
		t.Fatalf("digest keys must not consult the CR path, got %d GETs", hits)
	}
}

func TestRunLease_ForeignEmbeddedDigestRefuses(t *testing.T) {
	// The partition is keyed by digest, but the doc under it must BE that
	// digest's compile: a doc embedding a different releaseDigest never
	// re-binds — it fails closed.
	hits := 0
	runs := fakeAPI(t, crBody(testDigest), &hits)
	m := NewMap()
	m.PutSandbox(testDigest, sandboxDocBody(prodDigest)) // wrong embedded digest

	_, err := NewRunLeaseDocs(m, runs, nil).Get(context.Background(), "run:"+testRunID)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound for a foreign-embedded digest, got %v", err)
	}
}
