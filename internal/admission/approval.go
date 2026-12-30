package admission

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"strconv"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/weftplane/weftplane-gate/internal/approval"
	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/gatev1"
	"github.com/weftplane/weftplane-gate/internal/gatev1/gatev1connect"
	"github.com/weftplane/weftplane-gate/internal/peerctx"
)

// ApprovalServer serves the ApprovalService ConnectRPC surface (§5.6, C6).
// Core is the only consumer (it proxies the CLI/Console approval flow and
// asserts the human principal); DecideApproval re-verifies identity at
// decide time through the Service's Identity check, and the
// asserted actor must BE the verified mTLS peer — the header alone is an
// assertion any client-CA cert could forge. Callers without a
// verified peer (cert-less, or no client CA configured) are refused: the
// decide never serves as an unauthenticated control.
type ApprovalServer struct {
	gatev1connect.UnimplementedApprovalServiceHandler
	g *Gate
}

func NewApprovalServer(g *Gate) *ApprovalServer { return &ApprovalServer{g: g} }

// notWired is the nil-Service posture: the route answers, but every call
// fails closed until the workflow is configured — never a silent pass.
func notWired() error {
	return connect.NewError(connect.CodeFailedPrecondition,
		errors.New("approval workflow not configured"))
}

func (s *ApprovalServer) ListApprovals(ctx context.Context, req *connect.Request[gatev1.ListApprovalsRequest]) (*connect.Response[gatev1.ListApprovalsResponse], error) {
	if s.g.Approvals == nil {
		return nil, notWired()
	}
	in := req.Msg
	const defaultPage, maxPage = 50, 100
	size := int(in.GetPageSize())
	if size <= 0 {
		size = defaultPage
	}
	if size > maxPage {
		size = maxPage
	}
	offset := 0
	if in.GetPageToken() != "" {
		n, err := strconv.Atoi(in.GetPageToken())
		if err != nil || n < 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument,
				errors.New("page_token is not a valid cursor"))
		}
		offset = n
	}
	filtered := make([]approval.Approval, 0)
	live, err := s.g.Approvals.Store.List()
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	for _, a := range live {
		if matchesApprovalFilter(a, in) {
			filtered = append(filtered, a)
		}
	}
	// Stable page order: creation time, then ID. The in-memory store list
	// is unsorted, and an unstable order would duplicate/drop rows across
	// pages.
	sort.Slice(filtered, func(i, j int) bool {
		if !filtered[i].CreatedAt.Equal(filtered[j].CreatedAt) {
			return filtered[i].CreatedAt.Before(filtered[j].CreatedAt)
		}
		return filtered[i].ID < filtered[j].ID
	})
	if offset > len(filtered) {
		offset = len(filtered)
	}
	end := offset + size
	if end > len(filtered) {
		end = len(filtered)
	}
	out := make([]*gatev1.Approval, 0, end-offset)
	for _, a := range filtered[offset:end] {
		out = append(out, approvalToProto(a))
	}
	resp := &gatev1.ListApprovalsResponse{Approvals: out}
	if end < len(filtered) {
		resp.NextPageToken = strconv.Itoa(end)
	}
	return connect.NewResponse(resp), nil
}

// matchesApprovalFilter applies the §5.6 inbox filters; an unset filter
// field (empty string / zero Subject) matches anything.
func matchesApprovalFilter(a approval.Approval, in *gatev1.ListApprovalsRequest) bool {
	if in.GetStatus() != "" && a.Status != approval.Status(in.GetStatus()) {
		return false
	}
	if in.GetWorkspace() != "" && a.Workspace != in.GetWorkspace() {
		return false
	}
	if subj := in.GetSubject(); subj != nil {
		if subj.GetKind() != "" && a.SubjectKind != subj.GetKind() {
			return false
		}
		if subj.GetNs() != "" && a.SubjectNS != subj.GetNs() {
			return false
		}
		if subj.GetName() != "" && a.SubjectName != subj.GetName() {
			return false
		}
	}
	return true
}

func (s *ApprovalServer) GetApproval(ctx context.Context, req *connect.Request[gatev1.GetApprovalRequest]) (*connect.Response[gatev1.Approval], error) {
	if s.g.Approvals == nil {
		return nil, notWired()
	}
	a, ok, err := s.g.Approvals.Store.Get(req.Msg.GetId())
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound,
			errors.New("approval: not found"))
	}
	return connect.NewResponse(approvalToProto(a)), nil
}

// actorHeader is the Core-proxy forwarded identity: Core
// authenticates the human and forwards the principal; Gate re-verifies it
// at decide time AND binds it to the verified mTLS peer
// — a caller authenticated as one principal cannot decide as
// another. The request body never carries a principal — a body field
// would let any 9443 caller decide as anyone.
const actorHeader = "X-Weftplane-Actor-Id"

func (s *ApprovalServer) DecideApproval(ctx context.Context, req *connect.Request[gatev1.DecideApprovalRequest]) (*connect.Response[gatev1.Approval], error) {
	if s.g.Approvals == nil {
		return nil, notWired()
	}
	in := req.Msg
	principal := req.Header().Get(actorHeader)
	// G-1: the header is an assertion; the verified peer is the proof. Only
	// the verified Core proxy peer (sa/core) may forward a human principal
	// different from itself; any other client cert must name itself, and a
	// request with no verified peer (cert-less caller, or no client CA
	// configured) is refused outright — the decide is never an
	// unauthenticated control.
	peer, ok := peerctx.FromContext(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated,
			errors.New("decision requires a verified client certificate (no peer identity on the connection)"))
	}
	if principal == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("decision requires the "+actorHeader+" identity header (Core-proxy forwarded actor)"))
	}
	if principal != peer && !isCorePeer(peer) {
		return nil, connect.NewError(connect.CodeUnauthenticated,
			errors.New(actorHeader+" does not match the verified peer identity"))
	}
	// The wire digest is derived SERVER-SIDE from the object Core supplies:
	// a caller-supplied digest would let any 9443 caller void any pending
	// approval by asserting a moved generation (review F2). It is the
	// FALLBACK only — Service.Decide prefers the record's snapshotted
	// object, the exact bytes the reviewer saw, because structpb flattens
	// spec ints above 2^53 on this wire (the object stays REQUIRED so the
	// fallback always exists).
	if in.GetObject() == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("decision requires the live object to derive the change digest"))
	}
	wireDigest, err := audit.ObjectSpecDigest(json.RawMessage(protojson.Format(in.GetObject())))
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	a, err := s.g.Approvals.Decide(in.GetApprovalId(), principal, wireDigest,
		approval.Decision(in.GetDecision()), in.GetNote())
	if err != nil {
		// A refused decide can still have flipped state (invariant-3
		// expiry, invariant-1 supersede void): those transitions get their
		// §5.6 audit row even though the caller sees a refusal — the same
		// coverage the sweeper path gets. The refusal's
		// Flip reports whether THIS call flipped; a repeated decide
		// against an already-flipped approval writes no duplicate row.
		// Best-effort: the refusal carries the truth; a failed row is
		// logged, not masked.
		var r *approval.Refusal
		if errors.As(err, &r) {
			switch r.Flip {
			case approval.FlipExpired:
				if rerr := s.g.recordApprovalEvent(a, principal, audit.DecisionDeny, audit.ReasonApprovalExpired, nil); rerr != nil {
					slog.Warn("approval expiry audit row failed", "approvalId", a.ID, "err", rerr)
				}
			case approval.FlipSuperseded:
				if rerr := s.g.recordApprovalEvent(a, principal, audit.DecisionDeny, audit.ReasonApprovalVoid, nil); rerr != nil {
					slog.Warn("approval void audit row failed", "approvalId", a.ID, "err", rerr)
				}
			}
		}
		return nil, refusalError(err)
	}
	// Invariant 5: every transition is an audited event. The in-memory
	// chain cannot fail on append; the Postgres backend wraps state + row
	// in one transaction when it lands.
	if err := s.g.recordApprovalDecision(a, principal); err != nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("approval decision audit failed: "+err.Error()))
	}
	// Quorum-reached decisions flip the CR's condition post-response: the
	// satisfied stamp re-verifies the live spec against the bind digest
	// inside the writer's RMW; a moved spec stays
	// parked. Intermediate decides (quorum pending) stamp nothing.
	if s.g.Conditions != nil {
		switch a.Status {
		case approval.StatusApproved:
			s.g.Conditions.SatisfiedAsync(a.SubjectKind, a.SubjectNS, a.SubjectName, a.ChangeDigest, a.ID, a.RuleIDs)
		case approval.StatusDenied:
			s.g.Conditions.DeniedAsync(a.SubjectKind, a.SubjectNS, a.SubjectName, a.ID, a.RuleIDs)
		}
	}
	return connect.NewResponse(approvalToProto(a)), nil
}

// refusalError maps §5.6 binding-invariant refusals to Connect codes:
// unknown id → NotFound, malformed verb → InvalidArgument, every other
// refusal (superseded, self-approval, non-human, ineligible, expired,
// terminal state, void) → FailedPrecondition naming the invariant.
func refusalError(err error) error {
	var r *approval.Refusal
	if !errors.As(err, &r) {
		return connect.NewError(connect.CodeInternal, err)
	}
	code := connect.CodeFailedPrecondition
	switch {
	case errors.Is(r.Err, approval.ErrNotFound):
		code = connect.CodeNotFound
	case errors.Is(r.Err, approval.ErrBadDecision):
		code = connect.CodeInvalidArgument
	case errors.Is(r.Err, approval.ErrUnavailable):
		code = connect.CodeUnavailable
	}
	return connect.NewError(code, errors.New(r.Err.Error()))
}

func approvalToProto(a approval.Approval) *gatev1.Approval {
	out := &gatev1.Approval{
		Id:                a.ID,
		DecisionId:        a.DecisionID,
		ChangeDigest:      a.ChangeDigest,
		SubjectKind:       a.SubjectKind,
		SubjectNs:         a.SubjectNS,
		SubjectName:       a.SubjectName,
		Workspace:         a.Workspace,
		RequestedBy:       a.RequestedBy,
		ApprovalsRequired: int32(a.ApprovalsRequired),
		Status:            string(a.Status),
		ExpiresAt:         timestamppb.New(a.ExpiresAt),
		Note:              a.Note,
		VoidReason:        a.VoidReason,
		CreatedAt:         timestamppb.New(a.CreatedAt),
	}
	if a.DecidedAt != nil {
		out.DecidedBy = a.DecidedBy
		out.DecidedAt = timestamppb.New(*a.DecidedAt)
	}
	for _, r := range a.RequiredApprovers {
		out.RequiredApprovers = append(out.RequiredApprovers, &gatev1.ApproverRef{Type: r.Type, Id: r.ID})
	}
	for _, d := range a.Decisions {
		out.Decisions = append(out.Decisions, &gatev1.DecisionRecord{
			By: d.By, At: timestamppb.New(d.At), Decision: string(d.Decision),
			Note: d.Note, ViaGroups: d.ViaGroups,
		})
	}
	if len(a.Object) > 0 {
		// The snapshotted object as evaluated (§5.6 GetApproval detail).
		// The snapshot is the admission-evaluated object; secret values
		// never live inline in Weftplane objects (they are referenced, not
		// embedded), so the snapshot carries no secrets to redact.
		// Display rides structpb, whose numbers are float64: spec ints
		// above 2^53 SHOW flattened (9007199254740993 → ...992) while the
		// bound and decide digests derive from the record's lossless bytes
		// Deterministic and not exploitable — the digest
		// binds exactly what the policy engine evaluated, the record stays
		// authoritative at decide, and the flattening is display-only.
		var v structpb.Value
		if err := v.UnmarshalJSON(a.Object); err == nil {
			out.SnapshottedObject = &v
		}
	}
	return out
}
