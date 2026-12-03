package admission

import (
	"context"
	"encoding/json"
	"errors"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/gatev1"
	"github.com/weftplane/weftplane-gate/internal/gatev1/gatev1connect"
)

// ConnectServer serves the GateService ConnectRPC surface (§3.3, §6.2):
// the advisory eval points over the contract-identical proto shape —
// protojson camelCase matches the JSON eval API field-for-field, and the
// `object` google.protobuf.Value passes the raw JSON through unchanged.
// deploy-admission is not served here: it stays webhook-only.
type ConnectServer struct {
	gatev1connect.UnimplementedGateServiceHandler
	g *Gate
}

func NewConnectServer(g *Gate) *ConnectServer { return &ConnectServer{g: g} }

func (s *ConnectServer) Eval(ctx context.Context, req *connect.Request[gatev1.EvalRequest]) (*connect.Response[gatev1.EvalResponse], error) {
	in := req.Msg
	if !advisoryEvalPoints[in.GetEvalPoint()] {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("evalPoint must be one of publish|promotion|deploy-precheck|fleet-preflight"))
	}
	username, ok := bindForwardedActor(ctx, req.Header().Get("X-Weftplane-Actor-Id"), in.GetUsername())
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated,
			errors.New("X-Weftplane-Actor-Id does not match the verified peer identity"))
	}
	var obj json.RawMessage
	if v := in.GetObject(); v != nil {
		raw, err := protojson.Marshal(v)
		if err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("object is not a valid JSON value"))
		}
		obj = raw
	}
	v, err := s.g.Evaluate(ctx, &Evaluation{
		EvalPoint:  in.GetEvalPoint(),
		RequestID:  in.GetRequestId(),
		Username:   username,
		Operation:  in.GetOperation(),
		Kind:       in.GetKind(),
		Subject:    audit.Subject{Kind: in.GetKind(), Namespace: in.GetNamespace(), Name: in.GetName()},
		Workspace:  in.GetWorkspace(),
		SpecDigest: in.GetSpecDigest(),
		Repo:       in.GetRepo(),
		Digest:     in.GetDigest(),
		Object:     obj,
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("gate internal error: "+err.Error()))
	}
	return connect.NewResponse(&gatev1.EvalResponse{
		Decision:      v.Decision,
		DecisionId:    v.DecisionID,
		RuleIds:       v.RuleIDs,
		WouldDecision: v.WouldDecision,
		WouldRuleIds:  v.WouldRuleIDs,
		PolicySetHash: v.PolicySetHash,
		Message:       v.Message,
	}), nil
}
