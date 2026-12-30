package admission

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/weftplane/weftplane-gate/internal/approval"
	"github.com/weftplane/weftplane-gate/internal/audit"
	"github.com/weftplane/weftplane-gate/internal/gatev1"
	"github.com/weftplane/weftplane-gate/internal/gatev1/gatev1connect"
	"github.com/weftplane/weftplane-gate/internal/peerctx"
	"github.com/weftplane/weftplane-gate/internal/policy"
)

// approvalClient wires the RPC client through Handler; peer is injected as
// the verified peer identity the way the mTLS transport's ExtractIdentity
// does — plain httptest carries no TLS state to extract. Empty peer = a
// cert-less connection (no client CA / no presented chain).
func approvalClient(t *testing.T, g *Gate, peer string) gatev1connect.ApprovalServiceClient {
	t.Helper()
	var h http.Handler = Handler(g)
	if peer != "" {
		h = withPeer(h, peer)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return gatev1connect.NewApprovalServiceClient(srv.Client(), srv.URL)
}

func withPeer(next http.Handler, peer string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(peerctx.WithIdentity(r.Context(), peer)))
	})
}

// bindObj is the live object Core supplies with a decide; the seeded
// approval's change digest is derived from it the same way the wire layer
// does (server-side — the wire request never carries a digest). The digest
// projects the spec, so the object carries one — a specless object is
// unbindable.
var bindObj = json.RawMessage(`{"apiVersion":"weftplane.io/v1","kind":"AgentRelease","metadata":{"name":"one"},` +
	`"spec":{"artifact":{"digest":"` + testDigest + `","repository":"` + testRepo + `"}}}`)

// bigObj carries a spec int just above 2^53 — the exact shape structpb
// flattens on the decide wire (9007199254740993 → 9007199254740992), so a
// wire-derived digest can never match the bound generation.
var bigObj = json.RawMessage(`{"apiVersion":"weftplane.io/v1","kind":"AgentRelease","metadata":{"name":"big"},` +
	`"spec":{"artifact":{"digest":"` + testDigest + `","repository":"` + testRepo + `"},"threshold":9007199254740993}}`)

func bindObjValue(t *testing.T) *structpb.Value {
	t.Helper()
	var v structpb.Value
	if err := v.UnmarshalJSON(bindObj); err != nil {
		t.Fatal(err)
	}
	return &v
}

// bigObjValue is the structpb echo of bigObj — the int already flattened
// by UnmarshalJSON, exactly how Core's re-send of the snapshot arrives.
func bigObjValue(t *testing.T) *structpb.Value {
	t.Helper()
	var v structpb.Value
	if err := v.UnmarshalJSON(bigObj); err != nil {
		t.Fatal(err)
	}
	return &v
}

// derivedDigest is the seeded digest for bindObj — computed through the
// same canonicalization the server uses, so a decide carrying bindObj
// matches the bound generation.
func derivedDigest(t *testing.T) string {
	t.Helper()
	d, err := audit.ObjectSpecDigest(bindObj)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// decideReq builds a header-authenticated decide (the principal ALWAYS
// arrives via the Core-proxy identity header, never the body).
func decideReq(id, principal, decision string, obj *structpb.Value) *connect.Request[gatev1.DecideApprovalRequest] {
	req := connect.NewRequest(&gatev1.DecideApprovalRequest{ApprovalId: id, Decision: decision, Object: obj})
	req.Header().Set("X-Weftplane-Actor-Id", principal)
	return req
}

func seedApprovals(t *testing.T, now time.Time) (*Gate, *audit.Store) {
	t.Helper()
	engine, err := policy.NewEngine(nil)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	svc := &approval.Service{
		Store: approval.NewStore(),
		Now:   func() time.Time { return now },
		Identity: func(principal string) (bool, []string, error) {
			return principal == "0192human", []string{"team-sre"}, nil
		},
		Eligibility: func(string, []approval.ApproverRef) (bool, []string, error) {
			return true, []string{"team-sre"}, nil
		},
	}
	// d1 binds the snapshot era: Object stored, so decide digests derive
	// from the record (the wire object is advisory). d2 is the legacy
	// shape: no snapshot, ChangeDigest bound to the spec projection of
	// bindObj — the wire-fallback path.
	_, _ = svc.Store.Create(&approval.Approval{
		DecisionID: "d1", ChangeDigest: derivedDigest(t), SubjectKind: "AgentRelease",
		SubjectNS: "ai-agents", SubjectName: "one", Workspace: "ws-a",
		RequestedBy: "0192author", ApprovalsRequired: 1, ExpiresAt: now.Add(24 * time.Hour),
		Object: bindObj,
	})
	_, _ = svc.Store.Create(&approval.Approval{
		DecisionID: "d2", ChangeDigest: derivedDigest(t), SubjectKind: "AgentRelease",
		SubjectNS: "ai-agents", SubjectName: "two", Workspace: "ws-b",
		RequestedBy: "0192author", ApprovalsRequired: 1, ExpiresAt: now.Add(2 * time.Hour),
	})
	writer := audit.NewStore()
	return &Gate{Engine: engine, Writer: writer, Approvals: svc, Now: func() time.Time { return now }}, writer
}

// d64 is a full-width sha256 hex filler — the moved artifact pin.
func d64(c byte) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c
	}
	return string(b)
}

// TestApprovalSurfaceNotWired pins the nil-Service posture: every RPC
// fails closed while the workflow is unconfigured — the route answers,
// never a silent pass.
func TestApprovalSurfaceNotWired(t *testing.T) {
	client := approvalClient(t, &Gate{}, "")
	_, err := client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("list unwired: want FailedPrecondition, got %v", err)
	}
	_, err = client.GetApproval(context.Background(), connect.NewRequest(&gatev1.GetApprovalRequest{Id: "x"}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("get unwired: want FailedPrecondition, got %v", err)
	}
	_, err = client.DecideApproval(context.Background(), connect.NewRequest(&gatev1.DecideApprovalRequest{ApprovalId: "x"}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("decide unwired: want FailedPrecondition, got %v", err)
	}
}

// TestApprovalListFiltersAndPages exercises the §5.6 inbox filters and the
// page cursor.
func TestApprovalListFiltersAndPages(t *testing.T) {
	g, _ := seedApprovals(t, time.Now())
	client := approvalClient(t, g, "0192human")
	res, err := client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Msg.Approvals) != 2 {
		t.Fatalf("want both approvals, got %d", len(res.Msg.Approvals))
	}
	res, err = client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{
		Workspace: "ws-b",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Msg.Approvals) != 1 || res.Msg.Approvals[0].SubjectName != "two" {
		t.Fatalf("workspace filter: got %v", res.Msg.Approvals)
	}
	// Page size 1: first page then the cursor must reach the second row.
	res, err = client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{PageSize: 1}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Msg.Approvals) != 1 || res.Msg.NextPageToken == "" {
		t.Fatalf("first page: %+v token %q", res.Msg.Approvals, res.Msg.NextPageToken)
	}
	first := res.Msg.Approvals[0].Id
	res, err = client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{
		PageSize: 1, PageToken: res.Msg.NextPageToken,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Msg.Approvals) != 1 || res.Msg.Approvals[0].Id == first {
		t.Fatal("second page must hold the other row")
	}
}

// TestApprovalRefusalCodes pins the refusal→code mapping: unknown id is
// NotFound, a malformed verb is InvalidArgument, invariant refusals are
// FailedPrecondition naming the invariant.
func TestApprovalRefusalCodes(t *testing.T) {
	g, _ := seedApprovals(t, time.Now())
	client := approvalClient(t, g, "0192human")
	_, err := client.DecideApproval(context.Background(),
		decideReq("no-such-id", "0192human", "approve", bindObjValue(t)))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("unknown id: want NotFound, got %v", err)
	}
	res, err := client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	id := res.Msg.Approvals[0].Id
	_, err = client.DecideApproval(context.Background(),
		decideReq(id, "0192human", "maybe", bindObjValue(t)))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("bad verb: want InvalidArgument, got %v", err)
	}
	// A service-account actor rides its OWN verified peer — the peer
	// binding passes (peer == header) and the refusal comes from the
	// decide-time identity check (SA principals never carry approver
	// roles), not from a peer/header mismatch.
	saClient := approvalClient(t, g, "system:serviceaccount:weftplane:core")
	_, err = saClient.DecideApproval(context.Background(),
		decideReq(id, "system:serviceaccount:weftplane:core", "approve", bindObjValue(t)))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("SA decide: want FailedPrecondition, got %v", err)
	}
	// No identity header → refused before any state is touched: the
	// principal comes from the Core-proxy forwarded identity, never the
	// body (there IS no body principal field — blocker 1).
	_, err = client.DecideApproval(context.Background(), connect.NewRequest(&gatev1.DecideApprovalRequest{
		ApprovalId: id, Decision: "approve", Object: bindObjValue(t),
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("missing actor header: want InvalidArgument, got %v", err)
	}
	// No object → the digest cannot be derived server-side; refuse.
	_, err = client.DecideApproval(context.Background(),
		decideReq(id, "0192human", "approve", nil))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("missing object: want InvalidArgument, got %v", err)
	}
}

// TestDecidePeerBinding pins G-1: the forwarded actor header must agree
// with the verified mTLS peer — a header alone is an assertion any
// client-CA cert could forge. A peer naming a different principal
// refuses, and so does a cert-less connection (no client CA / no
// presented chain): the decide is never an unauthenticated control.
func TestDecidePeerBinding(t *testing.T) {
	g, _ := seedApprovals(t, time.Now())
	res, err := client0192(t, g).ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{Workspace: "ws-a"}))
	if err != nil {
		t.Fatal(err)
	}
	id := res.Msg.Approvals[0].Id

	// Verified peer that is not the asserted actor.
	other := approvalClient(t, g, "0192someoneelse")
	_, err = other.DecideApproval(context.Background(), decideReq(id, "0192human", "approve", bindObjValue(t)))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("peer/actor mismatch: want Unauthenticated, got %v", err)
	}

	// No verified peer at all (cert-less caller or no client CA).
	anon := approvalClient(t, g, "")
	_, err = anon.DecideApproval(context.Background(), decideReq(id, "0192human", "approve", bindObjValue(t)))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("cert-less decide: want Unauthenticated, got %v", err)
	}
	// And the refusal precedes every state transition: still pending.
	after, ok := clientGet(t, client0192(t, g), id)
	if !ok || after.Status != "pending" {
		t.Fatalf("refused decides must not touch state, got %s", after.Status)
	}
}

// TestDecideCorePeerForwardsActor pins the Core-proxy exception on decide:
// Core (verified peer sa/core or its SPIFFE URI) authenticates the human and
// forwards the principal; every other verified peer must still name itself.
func TestDecideCorePeerForwardsActor(t *testing.T) {
	for _, tc := range []struct{ peer, workspace string }{
		{"sa/core", "ws-a"},
		{"spiffe://weftplane/ns/weftplane/sa/core", "ws-b"},
	} {
		t.Run(tc.peer, func(t *testing.T) {
			g, _ := seedApprovals(t, time.Now())
			res, err := client0192(t, g).ListApprovals(context.Background(),
				connect.NewRequest(&gatev1.ListApprovalsRequest{Workspace: tc.workspace}))
			if err != nil {
				t.Fatal(err)
			}
			id := res.Msg.Approvals[0].Id
			core := approvalClient(t, g, tc.peer)
			got, err := core.DecideApproval(context.Background(), decideReq(id, "0192human", "approve", bindObjValue(t)))
			if err != nil {
				t.Fatalf("Core peer forwarded decide: %v", err)
			}
			if got.Msg.Status != "approved" || got.Msg.DecidedBy != "0192human" {
				t.Fatalf("decide = status %q decidedBy %q", got.Msg.Status, got.Msg.DecidedBy)
			}
		})
	}

	g, _ := seedApprovals(t, time.Now())
	res, err := client0192(t, g).ListApprovals(context.Background(),
		connect.NewRequest(&gatev1.ListApprovalsRequest{Workspace: "ws-a"}))
	if err != nil {
		t.Fatal(err)
	}
	svcPeer := approvalClient(t, g, "sa/gate")
	if _, err := svcPeer.DecideApproval(context.Background(),
		decideReq(res.Msg.Approvals[0].Id, "0192human", "approve", bindObjValue(t))); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("non-Core peer/actor mismatch: want Unauthenticated, got %v", err)
	}
}

// client0192 is a client riding the "0192human" verified peer.
func client0192(t *testing.T, g *Gate) gatev1connect.ApprovalServiceClient {
	t.Helper()
	return approvalClient(t, g, "0192human")
}

// TestApprovalDecideRoundTrip drives approve through the wire and asserts
// the proto projection of the §4.1 state.
func TestApprovalDecideRoundTrip(t *testing.T) {
	g, _ := seedApprovals(t, time.Now())
	client := approvalClient(t, g, "0192human")
	res, err := client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{Workspace: "ws-a"}))
	if err != nil {
		t.Fatal(err)
	}
	id := res.Msg.Approvals[0].Id
	got, err := client.DecideApproval(context.Background(),
		decideReq(id, "0192human", "approve", bindObjValue(t)))
	if err != nil {
		t.Fatal(err)
	}
	if got.Msg.Status != "approved" || got.Msg.DecidedBy != "0192human" || got.Msg.DecidedAt == nil {
		t.Fatalf("approved projection wrong: %+v", got.Msg)
	}
	if len(got.Msg.Decisions) != 1 || got.Msg.Decisions[0].Decision != "approve" {
		t.Fatalf("decision record missing: %+v", got.Msg.Decisions)
	}
	// The snapshot as evaluated surfaces on the detail (no secrets —
	// Weftplane objects reference secrets, never embed them).
	if got.Msg.SnapshottedObject == nil {
		t.Fatal("snapshotted_object must ride the detail")
	}
}

// TestDecideMovedObjectSupersedes pins blocker 2 (review F2): the decide
// digest is derived server-side, never taken from caller input — a decide
// carrying a moved generation voids the approval fail-closed, and no
// digest field exists to fake the match. On the wire-fallback row (d2,
// no snapshot) the wire digest still participates; snapshot rows
// decide from the record instead, and a CR flipped after bind is refused
// by the writer's live-GET check, not here. Under the spec projection
// the generation move is a SPEC move (metadata-only changes are inert —
// TestDecideMetadataMoveIsNotAGenerationMove). The Decide-triggered
// void also still writes its §5.6 audit row.
func TestDecideMovedObjectSupersedes(t *testing.T) {
	g, writer := seedApprovals(t, time.Now())
	client := approvalClient(t, g, "0192human")
	// d2 rides the wire-fallback path (no snapshot), so the wire digest
	// still participates in the supersede compare.
	res, err := client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{Workspace: "ws-b"}))
	if err != nil {
		t.Fatal(err)
	}
	id := res.Msg.Approvals[0].Id
	moved := specMovedValue(t)
	_, err = client.DecideApproval(context.Background(), decideReq(id, "0192human", "approve", moved))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("moved generation: want FailedPrecondition, got %v", err)
	}
	after, ok := clientGet(t, client, id)
	if !ok || after.Status != "void" {
		t.Fatalf("moved decide must void the approval, got %s", after.Status)
	}
	var sawVoid bool
	for _, row := range mustTail(t, writer, 10) {
		if row.EvalPoint == audit.EvalApproval && row.Reason == audit.ReasonApprovalVoid {
			sawVoid = true
		}
	}
	if !sawVoid {
		t.Fatal("decide-triggered void must write its audit row (review LOW-3)")
	}
}

// TestDecideMetadataMoveIsNotAGenerationMove pins the projection's
// inert half: metadata-only drift (the apiserver's uid/managedFields
// stamps, a label splice) does NOT supersede a pending approval — only a
// spec move is a generation move.
func TestDecideMetadataMoveIsNotAGenerationMove(t *testing.T) {
	g, _ := seedApprovals(t, time.Now())
	client := approvalClient(t, g, "0192human")
	// On the fallback row the wire projection is what compares — this is
	// the pin that metadata drift stays inert in that digest.
	res, err := client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{Workspace: "ws-b"}))
	if err != nil {
		t.Fatal(err)
	}
	id := res.Msg.Approvals[0].Id
	_, err = client.DecideApproval(context.Background(), decideReq(id, "0192human", "approve", metadataMovedValue(t)))
	if err != nil {
		t.Fatalf("metadata-only move must not supersede: %v", err)
	}
	after, ok := clientGet(t, client, id)
	if !ok || after.Status != "approved" {
		t.Fatalf("metadata-moved decide must approve, got %s", after.Status)
	}
}

// TestBigIntegerDecideApprovesViaRecordSnapshot pins the >2^53 trigger's
// load-bearing half: the decide digest derives from the RECORD's
// snapshotted object, not the wire echo — the snapshot is exactly the
// bytes the reviewer saw via GetApproval and round-trips losslessly,
// while structpb flattens the big spec int on the wire. Mutation-verified:
// under the old wire-only derivation this decide supersedes instead.
func TestBigIntegerDecideApprovesViaRecordSnapshot(t *testing.T) {
	now := time.Now()
	g, _ := seedApprovals(t, now)
	bigDigest, err := audit.ObjectSpecDigest(bigObj)
	if err != nil {
		t.Fatal(err)
	}
	created, err := g.Approvals.Store.Create(&approval.Approval{
		DecisionID: "d3", ChangeDigest: bigDigest, SubjectKind: "AgentRelease",
		SubjectNS: "ai-agents", SubjectName: "big", Workspace: "ws-a",
		RequestedBy: "0192author", ApprovalsRequired: 1, ExpiresAt: now.Add(24 * time.Hour),
		Object: bigObj,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := approvalClient(t, g, "0192human")
	if _, err := client.DecideApproval(context.Background(),
		decideReq(created.ID, "0192human", "approve", bigObjValue(t))); err != nil {
		t.Fatalf("big-int decide via record snapshot must approve, got %v", err)
	}
	after, ok := clientGet(t, client, created.ID)
	if !ok || after.Status != "approved" {
		t.Fatalf("want approved, got %q (ok=%v)", after.Status, ok)
	}
}

// specMovedValue is bindObj with a moved artifact pin — the generation
// move the supersede guard fires on.
func specMovedValue(t *testing.T) *structpb.Value {
	t.Helper()
	return objectValue(map[string]*structpb.Value{
		"name": structpb.NewStringValue("moved"),
	}, map[string]*structpb.Value{
		"artifact": structpb.NewStructValue(&structpb.Struct{Fields: map[string]*structpb.Value{
			"digest":     structpb.NewStringValue("sha256:" + d64('9')),
			"repository": structpb.NewStringValue(testRepo),
		}}),
	})
}

// metadataMovedValue is bindObj with metadata.name moved but the spec
// identical — under the spec projection the digest still matches.
func metadataMovedValue(t *testing.T) *structpb.Value {
	t.Helper()
	return objectValue(map[string]*structpb.Value{
		"name": structpb.NewStringValue("moved"),
	}, map[string]*structpb.Value{
		"artifact": structpb.NewStructValue(&structpb.Struct{Fields: map[string]*structpb.Value{
			"digest":     structpb.NewStringValue(testDigest),
			"repository": structpb.NewStringValue(testRepo),
		}}),
	})
}

func objectValue(metadata, spec map[string]*structpb.Value) *structpb.Value {
	return &structpb.Value{Kind: &structpb.Value_StructValue{StructValue: &structpb.Struct{
		Fields: map[string]*structpb.Value{
			"kind":     structpb.NewStringValue("AgentRelease"),
			"metadata": structpb.NewStructValue(&structpb.Struct{Fields: metadata}),
			"spec":     structpb.NewStructValue(&structpb.Struct{Fields: spec}),
		},
	}}}
}

// TestDecideRefusalFlipsStillAudit pins the expiry half: a
// refused decide that flips state (invariant 3) still writes its §5.6 row —
// the same coverage the sweeper path gets.
func TestDecideRefusalFlipsStillAudit(t *testing.T) {
	now := time.Now()
	g, writer := seedApprovals(t, now)
	client := approvalClient(t, g, "0192human")
	res, err := client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{Workspace: "ws-b"}))
	if err != nil {
		t.Fatal(err)
	}
	id := res.Msg.Approvals[0].Id
	// Move the deadline into the past: the decide refuses AND flips.
	live, ok, _ := g.Approvals.Store.Get(id)
	if !ok {
		t.Fatal("seed approval missing")
	}
	live.ExpiresAt = now.Add(-time.Hour)
	g.Approvals.Store.(*approval.Store).Seed(live)
	_, err = client.DecideApproval(context.Background(), decideReq(id, "0192human", "approve", bindObjValue(t)))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expired decide: want FailedPrecondition, got %v", err)
	}
	var sawExpired bool
	for _, row := range mustTail(t, writer, 10) {
		if row.EvalPoint == audit.EvalApproval && row.Reason == audit.ReasonApprovalExpired {
			sawExpired = true
		}
	}
	if !sawExpired {
		t.Fatal("decide-triggered expiry must write its audit row (review LOW-3)")
	}
}

// TestRefusalFlipWritesRowOnce pins the flip-once invariant end-to-end:
// the FIRST refused decide flips state and writes its §5.6 row; a repeated
// decide against the already-flipped approval observes a terminal refusal
// with no flip and must never duplicate the row (§4.1 unique pending
// constraint's memory-backend counterpart).
func TestRefusalFlipWritesRowOnce(t *testing.T) {
	t.Run("expired", func(t *testing.T) {
		now := time.Now()
		g, writer := seedApprovals(t, now)
		client := approvalClient(t, g, "0192human")
		res, err := client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{Workspace: "ws-b"}))
		if err != nil {
			t.Fatal(err)
		}
		id := res.Msg.Approvals[0].Id
		live, ok, _ := g.Approvals.Store.Get(id)
		if !ok {
			t.Fatal("seed approval missing")
		}
		live.ExpiresAt = now.Add(-time.Hour)
		g.Approvals.Store.(*approval.Store).Seed(live)
		for i := 0; i < 2; i++ {
			if _, err := client.DecideApproval(context.Background(), decideReq(id, "0192human", "approve", bindObjValue(t))); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("decide %d: want FailedPrecondition, got %v", i, err)
			}
		}
		n := 0
		for _, row := range mustTail(t, writer, 20) {
			if row.EvalPoint == audit.EvalApproval && row.Reason == audit.ReasonApprovalExpired {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("exactly one expiry flip-row, got %d", n)
		}
	})
	t.Run("superseded", func(t *testing.T) {
		now := time.Now()
		g, writer := seedApprovals(t, now)
		client := approvalClient(t, g, "0192human")
		// Fallback row (d2, no snapshot): the wire digest compares.
		res, err := client.ListApprovals(context.Background(), connect.NewRequest(&gatev1.ListApprovalsRequest{Workspace: "ws-b"}))
		if err != nil {
			t.Fatal(err)
		}
		id := res.Msg.Approvals[0].Id
		moved := specMovedValue(t)
		for i := 0; i < 2; i++ {
			if _, err := client.DecideApproval(context.Background(), decideReq(id, "0192human", "approve", moved)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("decide %d: want FailedPrecondition, got %v", i, err)
			}
		}
		n := 0
		for _, row := range mustTail(t, writer, 20) {
			if row.EvalPoint == audit.EvalApproval && row.Reason == audit.ReasonApprovalVoid {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("exactly one void flip-row, got %d", n)
		}
	})
}

func clientGet(t *testing.T, client gatev1connect.ApprovalServiceClient, id string) (*gatev1.Approval, bool) {
	t.Helper()
	res, err := client.GetApproval(context.Background(), connect.NewRequest(&gatev1.GetApprovalRequest{Id: id}))
	if err != nil {
		return nil, false
	}
	return res.Msg, true
}

// approvalBindingGate is testGate re-engined with a require-approval pack
// and a live approval service — the §6.4 binding path.
func approvalBindingGate(t *testing.T) (*Gate, *audit.Store, *approval.Service) {
	t.Helper()
	g, store, _, _ := testGate(t)
	engine, err := policy.NewEngine([]policy.Pack{{Rules: []policy.Rule{
		{ID: "r.req", Expression: "wp.publishCommitted()", Action: policy.ActionRequireApproval, Severity: "high",
			Approval: &policy.ApprovalSpec{Approvers: []policy.Approver{{Type: "user", ID: "0192approver"}}}},
	}, Mode: policy.ModeHard}})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	g.Engine = engine
	g.Approvals = &approval.Service{Store: approval.NewStore(), Now: func() time.Time { return g.Now() }}
	return g, store, g.Approvals
}

// bindObject is the AgentRelease body a require-approval verdict binds to;
// spec overrides the artifact pin — under the spec projection the §6.4
// change digest binds the spec alone, so a spec move is the generation
// move (a metadata-only splice is inert).
func bindObject(spec map[string]any) json.RawMessage {
	if spec == nil {
		spec = map[string]any{"artifact": map[string]any{"digest": testDigest, "repository": testRepo}}
	}
	obj := map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{"weftplane.io/digest": testDigest}},
		"spec":     spec,
	}
	raw, _ := json.Marshal(obj)
	return raw
}

func bindEval(spec map[string]any) *Evaluation {
	obj := bindObject(spec)
	return &Evaluation{
		RequestID: "req-bind", Username: "alice", Operation: "CREATE", Kind: "AgentRelease",
		Subject: audit.Subject{Kind: "AgentRelease", Namespace: "ai-agents", Name: "sre-assistant-prod"},
		Repo:    testRepo, Digest: testDigest, SpecDigest: testDigest, Object: obj,
	}
}

// TestRequireApprovalBindsAnApproval pins §6.4's pause: the enforcing
// require-approval verdict creates an approval bound to the decision id and
// the canonical-JSON change digest, the decision row's evidence names the
// approval, and the chain carries the approval.requested row.
func TestRequireApprovalBindsAnApproval(t *testing.T) {
	g, store, svc := approvalBindingGate(t)
	v, err := g.Admit(context.Background(), bindEval(nil))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionRequireApproval {
		t.Fatalf("want require-approval, got %+v", v)
	}
	list, _ := svc.Store.List()
	if len(list) != 1 {
		t.Fatalf("want exactly one approval, got %d", len(list))
	}
	a := list[0]
	if a.DecisionID != v.DecisionID {
		t.Fatalf("approval must bind the decision id: %s vs %s", a.DecisionID, v.DecisionID)
	}
	wantDigest, err := audit.ObjectSpecDigest(bindEval(nil).Object)
	if err != nil {
		t.Fatal(err)
	}
	if a.ChangeDigest != wantDigest || a.Status != approval.StatusPending || a.RequestedBy != "alice" {
		t.Fatalf("binding wrong: %+v", a)
	}
	if a.RequiredApprovers[0].ID != "0192approver" {
		t.Fatalf("approvers must come from the rule's spec: %+v", a.RequiredApprovers)
	}
	// The decision row's evidence carries the approval id.
	d, err := store.ByID(v.DecisionID)
	if err != nil {
		t.Fatal(err)
	}
	var ev map[string]any
	if err := json.Unmarshal(d.Evidence, &ev); err != nil {
		t.Fatal(err)
	}
	if ev["approvalId"] != a.ID {
		t.Fatalf("decision evidence must name the approval: %v", ev["approvalId"])
	}
	// The chain carries the approval.requested row.
	tail := mustTail(t, store, 10)
	var requested bool
	for _, row := range tail {
		if row.EvalPoint == audit.EvalApproval && row.Reason == audit.ReasonApprovalPending {
			requested = true
		}
	}
	if !requested {
		t.Fatal("approval.requested audit row missing")
	}
}

// TestRequireApprovalReevalReuses pins idempotency: a re-evaluation of the
// same generation must not stack approvals.
func TestRequireApprovalReevalReuses(t *testing.T) {
	g, _, svc := approvalBindingGate(t)
	if _, err := g.Admit(context.Background(), bindEval(nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Admit(context.Background(), bindEval(nil)); err != nil {
		t.Fatal(err)
	}
	if got, _ := svc.Store.List(); len(got) != 1 {
		t.Fatalf("same generation must reuse the approval, got %d", len(got))
	}
}

// TestRequireApprovalReusesApprovedGeneration pins the same-generation
// reuse for a decided approval: the operator's own metadata writes re-enter
// admission at the same spec digest, so an approved change must not open a
// fresh window (nor re-park the release).
func TestRequireApprovalReusesApprovedGeneration(t *testing.T) {
	g, store, svc := approvalBindingGate(t)
	svc.Identity = func(string) (bool, []string, error) { return true, nil, nil }
	svc.Eligibility = func(string, []approval.ApproverRef) (bool, []string, error) { return true, nil, nil }
	if _, err := g.Admit(context.Background(), bindEval(nil)); err != nil {
		t.Fatal(err)
	}
	list, _ := svc.Store.List()
	if len(list) != 1 {
		t.Fatalf("want one bound approval, got %d", len(list))
	}
	approved, err := svc.Decide(list[0].ID, "0192approver", list[0].ChangeDigest, approval.DecisionApprove, "")
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	v, err := g.Admit(context.Background(), bindEval(nil))
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionRequireApproval {
		t.Fatalf("policy verdict stays require-approval, got %+v", v)
	}
	got, _ := svc.Store.List()
	if len(got) != 1 || got[0].Status != approval.StatusApproved {
		t.Fatalf("approved generation must be reused, got %+v", got)
	}
	d, err := store.ByID(v.DecisionID)
	if err != nil {
		t.Fatal(err)
	}
	var ev map[string]any
	if err := json.Unmarshal(d.Evidence, &ev); err != nil {
		t.Fatal(err)
	}
	if ev["approvalId"] != approved.ID {
		t.Fatalf("decision evidence must name the reused approval: %v", ev["approvalId"])
	}
}

// TestRequireApprovalWebhookAllows pins the park posture at the
// wire: the enforcing require-approval review is ALLOWED (the pause is the
// §6.4 condition, not a deny), with the binding and the require-approval
// decision row unchanged behind the allow.
func TestRequireApprovalWebhookAllows(t *testing.T) {
	g, store, svc := approvalBindingGate(t)
	env := postAdmission(t, g, admissionBody("alice"))
	if env.Response == nil || !env.Response.Allowed {
		t.Fatalf("require-approval must allow the write, got %+v", env)
	}
	if env.Response.Status != nil {
		t.Errorf("allow carries no status: %+v", env.Response.Status)
	}
	if got, _ := svc.Store.List(); len(got) != 1 {
		t.Fatalf("the allow must still bind its approval, got %d", len(got))
	}
	// The chain carries the bind row (eval_point=approval) plus the
	// require-approval decision row.
	tail := mustTail(t, store, 10)
	var decided bool
	for _, row := range tail {
		if row.EvalPoint == audit.EvalDeployAdmission && row.Decision == audit.DecisionRequireApproval {
			decided = true
		}
	}
	if !decided {
		t.Fatalf("require-approval decision row must record: %+v", tail)
	}
}

// TestRequireApprovalSupersedes pins §6.4 supersede: a moved generation
// (a spec move, per the projection) voids the pending approval (with an
// audit row) and binds a fresh one.
func TestRequireApprovalSupersedes(t *testing.T) {
	g, store, svc := approvalBindingGate(t)
	if _, err := g.Admit(context.Background(), bindEval(nil)); err != nil {
		t.Fatal(err)
	}
	v2, err := g.Admit(context.Background(), bindEval(map[string]any{
		"artifact": map[string]any{"digest": "sha256:" + d64('9'), "repository": testRepo},
	}))
	if err != nil {
		t.Fatal(err)
	}
	_ = v2
	all, _ := svc.Store.List()
	if len(all) != 2 {
		t.Fatalf("want old + new approval, got %d", len(all))
	}
	var voided, pending *approval.Approval
	for i := range all {
		switch all[i].Status {
		case approval.StatusVoid:
			voided = &all[i]
		case approval.StatusPending:
			pending = &all[i]
		}
	}
	if voided == nil || pending == nil || voided.ID == pending.ID {
		t.Fatalf("want one voided + one pending, got %+v", all)
	}
	if voided.VoidReason != "superseded by a newer generation" {
		t.Fatalf("void reason wrong: %q", voided.VoidReason)
	}
	var sawVoidRow bool
	for _, row := range mustTail(t, store, 10) {
		if row.EvalPoint == audit.EvalApproval && row.Reason == audit.ReasonApprovalVoid {
			sawVoidRow = true
		}
	}
	if !sawVoidRow {
		t.Fatal("supersede audit row missing")
	}
}

// TestAdvisoryRequireApprovalDoesNotBind pins the eval-point binding: the
// advisory pre-checks observe require-approval; only the enforcing webhook
// binds approvals.
func TestAdvisoryRequireApprovalDoesNotBind(t *testing.T) {
	g, _, svc := approvalBindingGate(t)
	ev := bindEval(nil)
	ev.Advisory = true
	ev.EvalPoint = audit.EvalDeployPrecheck
	v, err := g.Evaluate(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}
	if v.Decision != audit.DecisionRequireApproval {
		t.Fatalf("advisory path must still report require-approval, got %s", v.Decision)
	}
	if got, _ := svc.Store.List(); len(got) != 0 {
		t.Fatalf("advisory eval must not bind, got %d approvals", len(got))
	}
}

// TestSweepApprovalsWritesAuditRows drives the sweeper through the Gate and
// asserts the expiry audit coverage.
func TestSweepApprovalsWritesAuditRows(t *testing.T) {
	g, store, _ := approvalBindingGate(t)
	if _, err := g.Admit(context.Background(), bindEval(nil)); err != nil {
		t.Fatal(err)
	}
	g.Now = func() time.Time { t, _ := time.Parse(time.RFC3339, testNow); return t.Add(25 * time.Hour) }
	swept := g.SweepApprovals()
	if len(swept) != 1 {
		t.Fatalf("want one swept, got %v", swept)
	}
	var sawExpired bool
	for _, row := range mustTail(t, store, 10) {
		if row.EvalPoint == audit.EvalApproval && row.Reason == audit.ReasonApprovalExpired {
			sawExpired = true
		}
	}
	if !sawExpired {
		t.Fatal("expiry audit row missing")
	}
}
