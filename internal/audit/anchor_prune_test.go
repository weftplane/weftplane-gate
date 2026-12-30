package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gate/internal/audit"
)

func TestAnchorStoreAndReadVerification(t *testing.T) {
	s := audit.NewStore()
	if _, err := s.LatestAnchor(); !errors.Is(err, audit.ErrNoAnchor) {
		t.Fatalf("empty latest anchor err = %v, want ErrNoAnchor", err)
	}

	zeroHash := append([]byte(nil), audit.GenesisHash...)
	a0 := &audit.Anchor{AnchoredAt: time.Unix(100, 0).UTC(), HeadHash: zeroHash, HeadLength: 0, Sink: "file:/tmp/a", Receipt: json.RawMessage(`{"seq":1}`)}
	if err := s.InsertAnchor(a0); err != nil {
		t.Fatal(err)
	}
	if a0.ID == "" || a0.HeadID != audit.ZeroHeadID {
		t.Fatalf("anchor defaults: %+v", a0)
	}
	if ok, err := audit.VerifyAnchorOnRead(s, a0); !ok || err != nil {
		t.Fatalf("empty-chain genesis anchor verify = %v, %v", ok, err)
	}
	badZero := &audit.Anchor{HeadHash: bytes.Repeat([]byte{1}, 32), HeadLength: 0, Sink: "file:/tmp/a"}
	if ok, err := audit.VerifyAnchorOnRead(s, badZero); ok || err != nil {
		t.Fatalf("empty-chain non-genesis anchor verify = %v, %v", ok, err)
	}

	if err := s.InsertAnchor(nil); err == nil {
		t.Fatal("nil anchor must be rejected")
	}
	for _, bad := range []*audit.Anchor{
		{HeadHash: []byte{1}, Sink: "x"},
		{HeadHash: zeroHash, HeadLength: -1, Sink: "x"},
		{HeadHash: zeroHash, Sink: ""},
		{HeadHash: zeroHash, Sink: "x", Receipt: json.RawMessage(`{bad`)},
		{ID: a0.ID, HeadHash: zeroHash, Sink: "x"},
	} {
		if err := s.InsertAnchor(bad); err == nil {
			t.Errorf("invalid anchor accepted: %+v", bad)
		}
	}

	d1 := contractDecision("01920000-0000-0000-0000-000000000101")
	d1.Time = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	if err := s.Append(d1); err != nil {
		t.Fatal(err)
	}
	a1 := &audit.Anchor{AnchoredAt: time.Unix(200, 0).UTC(), HeadID: d1.ID, HeadHash: d1.EntryHash, HeadLength: 1, Sink: "file:/tmp/a"}
	if err := s.InsertAnchor(a1); err != nil {
		t.Fatal(err)
	}
	if ok, err := audit.VerifyAnchorOnRead(s, a1); !ok || err != nil {
		t.Fatalf("verified anchor = %v, %v", ok, err)
	}
	tampered := *a1
	tampered.HeadHash = bytes.Repeat([]byte{9}, 32)
	if ok, err := audit.VerifyAnchorOnRead(s, &tampered); !ok || err == nil {
		t.Fatalf("tampered anchor = %v, %v", ok, err)
	}
	badLen := *a1
	badLen.HeadHash = []byte{1}
	if ok, err := audit.VerifyAnchorOnRead(s, &badLen); !ok || err == nil {
		t.Fatalf("malformed anchor = %v, %v", ok, err)
	}

	latest, err := s.LatestAnchor()
	if err != nil || latest.ID != a1.ID {
		t.Fatalf("latest = %+v, %v", latest, err)
	}
	list, err := s.ListAnchors(1)
	if err != nil || len(list) != 1 || list[0].ID != a1.ID {
		t.Fatalf("list limit 1 = %+v, %v", list, err)
	}

	// Pruning the anchored row leaves the anchor unverifiable locally (not
	// an error): retention drops rows while anchors survive.
	d2 := contractDecision("01920000-0000-0000-0000-000000000102")
	d2.Time = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	if err := s.Append(d2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PruneDecisionsBefore(context.Background(), d2.Time); err != nil {
		t.Fatal(err)
	}
	if ok, err := audit.VerifyAnchorOnRead(s, a1); ok || err != nil {
		t.Fatalf("pruned-head anchor = %v, %v, want false,nil", ok, err)
	}
	a2 := &audit.Anchor{HeadID: d2.ID, HeadHash: d2.EntryHash, HeadLength: 2, Sink: "file:/tmp/a"}
	if err := s.InsertAnchor(a2); err != nil {
		t.Fatal(err)
	}
	if ok, err := audit.VerifyAnchorOnRead(s, a2); !ok || err != nil {
		t.Fatalf("retained anchor = %v, %v", ok, err)
	}
	beyond := *a2
	beyond.HeadLength = 3
	if ok, err := audit.VerifyAnchorOnRead(s, &beyond); !ok || err == nil {
		t.Fatalf("anchor beyond chain length = %v, %v", ok, err)
	}
}

func TestMemoryRetentionPruneKeepsChainVerifiable(t *testing.T) {
	s := audit.NewStore()
	t1 := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	mk := func(suffix string, at time.Time) *audit.Decision {
		d := contractDecision("01920000-0000-0000-0000-0000000002" + suffix)
		d.Time = at
		return d
	}
	d1, d2, d3 := mk("01", t1), mk("02", t1.Add(time.Hour)), mk("03", t1.Add(2*time.Hour))
	for _, d := range []*audit.Decision{d1, d2, d3} {
		if err := s.Append(d); err != nil {
			t.Fatal(err)
		}
	}
	res, err := s.PruneDecisionsBefore(context.Background(), d2.Time)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decisions != 1 || res.PrunedLen != 1 || !bytes.Equal(res.HeadHash, d1.EntryHash) {
		t.Fatalf("prune result = %+v", res)
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify after prune: %v", err)
	}
	head, err := s.HeadPtr()
	if err != nil || head.Length != 3 || head.ID != d3.ID || !bytes.Equal(head.Hash, d3.EntryHash) {
		t.Fatalf("head after prune = %+v, %v", head, err)
	}
	if first, ok, err := s.FirstDecisionTime(); err != nil || !ok || !first.Equal(d2.Time) {
		t.Fatalf("first retained time = %v, %v, %v", first, ok, err)
	}
	if _, err := s.DecisionHashAtLength(1); !errors.Is(err, audit.ErrNotFound) {
		t.Fatalf("pruned length err = %v", err)
	}
	if got, err := s.DecisionHashAtLength(2); err != nil || !bytes.Equal(got, d2.EntryHash) {
		t.Fatalf("length 2 hash = %x, %v", got, err)
	}
	if err := s.VerifyTail(2); err != nil {
		t.Fatalf("verify tail: %v", err)
	}

	d4 := mk("04", t1.Add(3*time.Hour))
	if err := s.Append(d4); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d4.PrevHash, d3.EntryHash) {
		t.Fatal("append after prune must link onto the retained head")
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify after post-prune append: %v", err)
	}

	res, err = s.PruneDecisionsBefore(context.Background(), t1.Add(3*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decisions != 2 || res.PrunedLen != 3 || !bytes.Equal(res.HeadHash, d3.EntryHash) {
		t.Fatalf("second prune result = %+v", res)
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify after second prune: %v", err)
	}

	// Prune everything, then append: the chain continues from the recorded
	// prune boundary instead of genesis.
	res, err = s.PruneDecisionsBefore(context.Background(), t1.Add(4*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decisions != 1 || res.PrunedLen != 4 || !bytes.Equal(res.HeadHash, d4.EntryHash) {
		t.Fatalf("full prune result = %+v", res)
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify empty retained chain: %v", err)
	}
	head, err = s.HeadPtr()
	if err != nil || head.Length != 4 || head.ID != audit.ZeroHeadID || !bytes.Equal(head.Hash, d4.EntryHash) {
		t.Fatalf("head after full prune = %+v, %v", head, err)
	}
	d5 := mk("05", t1.Add(5*time.Hour))
	if err := s.Append(d5); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d5.PrevHash, d4.EntryHash) {
		t.Fatal("append after full prune must chain from the prune root")
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify after post-full-prune append: %v", err)
	}
	if err := s.VerifyTail(1); err != nil {
		t.Fatalf("verify tail 1: %v", err)
	}
}

func TestPGAnchorsPruneAndTail(t *testing.T) {
	s := newPGAudit(t)
	if _, err := s.LatestAnchor(); !errors.Is(err, audit.ErrNoAnchor) {
		t.Fatalf("empty latest anchor err = %v", err)
	}
	head, err := s.HeadPtr()
	if err != nil || head.Length != 0 || head.ID != audit.ZeroHeadID || !bytes.Equal(head.Hash, audit.GenesisHash) {
		t.Fatalf("empty head = %+v, %v", head, err)
	}
	genesis := &audit.Anchor{AnchoredAt: time.Unix(100, 0).UTC(), HeadHash: append([]byte(nil), audit.GenesisHash...), HeadLength: 0, Sink: "file:/tmp/a"}
	if err := s.InsertAnchor(genesis); err != nil {
		t.Fatal(err)
	}
	if ok, err := audit.VerifyAnchorOnRead(s, genesis); !ok || err != nil {
		t.Fatalf("genesis anchor verify = %v, %v", ok, err)
	}

	t1 := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	mk := func(suffix string, at time.Time) *audit.Decision {
		d := contractDecision("01920000-0000-0000-0000-0000000004" + suffix)
		d.Time = at
		return d
	}
	d1, d2, d3 := mk("01", t1), mk("02", t1.Add(time.Hour)), mk("03", t1.Add(2*time.Hour))
	for _, d := range []*audit.Decision{d1, d2, d3} {
		if err := s.Append(d); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify initial: %v", err)
	}
	a1 := &audit.Anchor{AnchoredAt: time.Unix(200, 0).UTC(), HeadID: d1.ID, HeadHash: d1.EntryHash, HeadLength: 1, Sink: "http:https://sink.example/a", Receipt: json.RawMessage(`{"seq":1}`)}
	if err := s.InsertAnchor(a1); err != nil {
		t.Fatal(err)
	}
	if ok, err := audit.VerifyAnchorOnRead(s, a1); !ok || err != nil {
		t.Fatalf("anchor length 1 verify = %v, %v", ok, err)
	}
	if err := s.InsertAnchor(&audit.Anchor{HeadHash: []byte{1}, Sink: "x"}); err == nil {
		t.Fatal("malformed anchor accepted")
	}

	n, err := s.CountDecisionsBefore(context.Background(), d2.Time)
	if err != nil || n != 1 {
		t.Fatalf("count before = %d, %v", n, err)
	}
	res, err := s.PruneDecisionsBefore(context.Background(), d2.Time)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decisions != 1 || res.PrunedLen != 1 || !bytes.Equal(res.HeadHash, d1.EntryHash) {
		t.Fatalf("prune result = %+v", res)
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify after prune: %v", err)
	}
	head, err = s.HeadPtr()
	if err != nil || head.Length != 3 || head.ID != d3.ID || !bytes.Equal(head.Hash, d3.EntryHash) {
		t.Fatalf("head after prune = %+v, %v", head, err)
	}
	if first, ok, err := s.FirstDecisionTime(); err != nil || !ok || !first.Equal(d2.Time) {
		t.Fatalf("first retained time = %v, %v, %v", first, ok, err)
	}
	if _, err := s.DecisionHashAtLength(1); !errors.Is(err, audit.ErrNotFound) {
		t.Fatalf("pruned length err = %v", err)
	}
	if got, err := s.DecisionHashAtLength(2); err != nil || !bytes.Equal(got, d2.EntryHash) {
		t.Fatalf("length 2 hash = %x, %v", got, err)
	}
	if ok, err := audit.VerifyAnchorOnRead(s, a1); ok || err != nil {
		t.Fatalf("pruned-head anchor = %v, %v, want false,nil", ok, err)
	}
	if err := s.VerifyTail(2); err != nil {
		t.Fatalf("verify tail 2: %v", err)
	}
	if err := s.VerifyTail(1); err != nil {
		t.Fatalf("verify tail 1: %v", err)
	}

	d4 := mk("04", t1.Add(3*time.Hour))
	if err := s.Append(d4); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d4.PrevHash, d3.EntryHash) {
		t.Fatal("append after prune must link onto retained head")
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify after post-prune append: %v", err)
	}
	if err := s.VerifyTail(1); err != nil {
		t.Fatalf("verify tail 1 after append: %v", err)
	}
	a4 := &audit.Anchor{AnchoredAt: time.Unix(300, 0).UTC(), HeadID: d4.ID, HeadHash: d4.EntryHash, HeadLength: 4, Sink: "memory"}
	if err := s.InsertAnchor(a4); err != nil {
		t.Fatal(err)
	}
	latest, err := s.LatestAnchor()
	if err != nil || latest.ID != a4.ID || string(latest.Receipt) != "" {
		t.Fatalf("latest anchor = %+v, %v", latest, err)
	}
	list, err := s.ListAnchors(2)
	if err != nil || len(list) != 2 || list[0].ID != a4.ID || string(list[0].Receipt) != "" {
		t.Fatalf("list anchors = %+v, %v", list, err)
	}
	var receipt map[string]any
	if err := json.Unmarshal(list[1].Receipt, &receipt); err != nil || receipt["seq"] != float64(1) {
		t.Fatalf("listed receipt = %s, %v", list[1].Receipt, err)
	}
	if ok, err := audit.VerifyAnchorOnRead(s, a4); !ok || err != nil {
		t.Fatalf("anchor length 4 verify = %v, %v", ok, err)
	}

	res, err = s.PruneDecisionsBefore(context.Background(), t1.Add(4*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decisions != 3 || res.PrunedLen != 4 || !bytes.Equal(res.HeadHash, d4.EntryHash) {
		t.Fatalf("full prune result = %+v", res)
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify empty retained chain: %v", err)
	}
	head, err = s.HeadPtr()
	if err != nil || head.Length != 4 || head.ID != audit.ZeroHeadID || !bytes.Equal(head.Hash, d4.EntryHash) {
		t.Fatalf("head after full prune = %+v, %v", head, err)
	}
	d5 := mk("05", t1.Add(5*time.Hour))
	if err := s.Append(d5); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d5.PrevHash, d4.EntryHash) {
		t.Fatal("append after full prune must chain from prune root")
	}
	if err := s.Verify(); err != nil {
		t.Fatalf("verify after post-full-prune append: %v", err)
	}
	if err := s.VerifyTail(1); err != nil {
		t.Fatalf("verify tail after full prune append: %v", err)
	}
	head, err = s.HeadPtr()
	if err != nil || head.Length != 5 || head.ID != d5.ID || !bytes.Equal(head.Hash, d5.EntryHash) {
		t.Fatalf("final head = %+v, %v", head, err)
	}
}

func TestMemoryVerifyTailDetectsTamper(t *testing.T) {
	s := audit.NewStore()
	d1 := contractDecision("01920000-0000-0000-0000-000000000301")
	d1.Time = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	d2 := contractDecision("01920000-0000-0000-0000-000000000302")
	d2.Time = time.Date(2026, 11, 21, 13, 0, 0, 0, time.UTC)
	for _, d := range []*audit.Decision{d1, d2} {
		if err := s.Append(d); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.VerifyTail(1); err != nil {
		t.Fatalf("verify tail 1: %v", err)
	}
	if err := s.VerifyTail(0); err != nil {
		t.Fatalf("verify tail 0 should be a no-op: %v", err)
	}
	got, err := s.ByID(d2.ID)
	if err != nil {
		t.Fatal(err)
	}
	got.EntryHash = bytes.Repeat([]byte{7}, 32)
	if err := s.VerifyTail(1); err == nil {
		t.Fatal("tampered tail must fail verification")
	}
}
