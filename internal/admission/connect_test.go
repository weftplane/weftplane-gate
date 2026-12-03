package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/weftplane/weftplane-gate/internal/gatev1"
	"github.com/weftplane/weftplane-gate/internal/gatev1/gatev1connect"
)

func connectClient(t *testing.T, g *Gate) gatev1connect.GateServiceClient {
	t.Helper()
	srv := httptest.NewServer(Handler(g))
	t.Cleanup(srv.Close)
	return gatev1connect.NewGateServiceClient(srv.Client(), srv.URL)
}

// TestConnectEvalParity asserts the Connect surface returns the same
// verdict as the JSON eval API for the same input (§6.2 contract identity).
func TestConnectEvalParity(t *testing.T) {
	g, _, _, _ := testGate(t)
	client := connectClient(t, g)

	obj, _ := structpb.NewValue(map[string]interface{}{"spec": map[string]interface{}{"agent": "hello-sre"}})
	req := connect.NewRequest(&gatev1.EvalRequest{
		EvalPoint: "publish", Username: "alice", Kind: "AgentRelease",
		Namespace: "acme", Name: "hello-sre", Repo: testRepo,
		Digest: testDigest, Operation: "CREATE", Object: obj,
	})
	res, err := client.Eval(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(evalRequest{
		EvalPoint: "publish", Username: "alice", Kind: "AgentRelease",
		Namespace: "acme", Name: "hello-sre", Repo: testRepo,
		Digest: testDigest, Operation: "CREATE",
		Object: json.RawMessage(`{"spec":{"agent":"hello-sre"}}`),
	})
	httpReq, _ := http.NewRequest(http.MethodPost, "/v1/eval", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	g.serveEval(rec, httpReq)
	if rec.Code != 200 {
		t.Fatalf("JSON eval status %d: %s", rec.Code, rec.Body.String())
	}
	var jr evalResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &jr); err != nil {
		t.Fatal(err)
	}

	// DecisionIDs are minted per eval, so parity is decision + rules + hash.
	if res.Msg.GetDecision() != jr.Decision {
		t.Errorf("verdict mismatch: connect %+v vs json %+v", res.Msg, jr)
	}
	if res.Msg.GetPolicySetHash() != jr.PolicySetHash || res.Msg.GetMessage() != jr.Message {
		t.Errorf("verdict metadata mismatch: connect %+v vs json %+v", res.Msg, jr)
	}
	if len(res.Msg.GetRuleIds()) != len(jr.RuleIDs) {
		t.Errorf("ruleIds mismatch: %v vs %v", res.Msg.GetRuleIds(), jr.RuleIDs)
	}
}

func TestConnectEvalRejectsDeployAdmission(t *testing.T) {
	g, _, _, _ := testGate(t)
	client := connectClient(t, g)
	res, err := client.Eval(context.Background(), connect.NewRequest(&gatev1.EvalRequest{
		EvalPoint: "deploy-admission", Username: "alice", Kind: "AgentRelease",
		Digest: testDigest,
	}))
	if err == nil {
		t.Fatalf("deploy-admission must not serve over Connect, got %+v", res.Msg)
	}
	var cerr *connect.Error
	if !errors.As(err, &cerr) || cerr.Code() != connect.CodeInvalidArgument {
		t.Errorf("want CodeInvalidArgument, got %v", err)
	}
}

// TestEvalForwardedActorWins asserts the forwarded actor header overrides
// the request-body username on both eval surfaces (eval username comes
// from the authenticated channel, not the body).
func TestEvalForwardedActorWins(t *testing.T) {
	g, _, _, _ := testGate(t)
	client := connectClient(t, g)

	// mallory has no identity mapping; alice does. The forwarded header
	// must win, so the verdict is NOT the identity-unavailable deny.
	pinned := map[string]interface{}{
		"metadata": map[string]interface{}{
			"annotations": map[string]interface{}{"weftplane.io/digest": testDigest},
		},
	}
	res, err := client.Eval(context.Background(), func() *connect.Request[gatev1.EvalRequest] {
		obj, _ := structpb.NewValue(pinned)
		r := connect.NewRequest(&gatev1.EvalRequest{
			EvalPoint: "publish", Username: "mallory", Kind: "AgentRelease",
			Namespace: "acme", Name: "hello-sre", Repo: testRepo,
			Digest: testDigest, SpecDigest: testDigest, Operation: "CREATE", Object: obj,
		})
		r.Header().Set("X-Weftplane-Actor-Id", "alice")
		return r
	}())
	if err != nil {
		t.Fatal(err)
	}
	if res.Msg.GetDecision() != "allow" {
		t.Errorf("forwarded actor ignored: %+v", res.Msg)
	}

	body, _ := json.Marshal(evalRequest{
		EvalPoint: "publish", Username: "mallory", Kind: "AgentRelease",
		Namespace: "acme", Name: "hello-sre", Repo: testRepo,
		Digest: testDigest, SpecDigest: testDigest, Operation: "CREATE",
		Object: json.RawMessage(`{"metadata":{"annotations":{"weftplane.io/digest":"` + testDigest + `"}}}`),
	})
	httpReq, _ := http.NewRequest(http.MethodPost, "/v1/eval", bytes.NewReader(body))
	httpReq.Header.Set("X-Weftplane-Actor-Id", "alice")
	rec := httptest.NewRecorder()
	g.serveEval(rec, httpReq)
	var jr evalResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &jr); err != nil {
		t.Fatal(err)
	}
	if jr.Decision != "allow" {
		t.Errorf("JSON path forwarded actor ignored: %+v", jr)
	}
}
