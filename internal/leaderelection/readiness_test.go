package leaderelection

import (
	"testing"
	"time"
)

func TestReadinessGateDebouncesTransientFailures(t *testing.T) {
	start := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	g := newReadinessGate(start, 10*time.Second)

	if g.failed(start.Add(1 * time.Second)) {
		t.Fatal("first failed round must not fail readiness")
	}
	if g.failed(start.Add(2 * time.Second)) {
		t.Fatal("two failed rounds must not fail readiness")
	}
	g.succeeded(start.Add(3 * time.Second))
	if g.failed(start.Add(4 * time.Second)) {
		t.Fatal("failure after a successful round must not fail readiness")
	}
	if g.failed(start.Add(5 * time.Second)) {
		t.Fatal("two failures after a successful round must not fail readiness")
	}
	if !g.failed(start.Add(6 * time.Second)) {
		t.Fatal("three consecutive failures must fail readiness")
	}
	g.succeeded(start.Add(7 * time.Second))
	if g.failed(start.Add(8 * time.Second)) {
		t.Fatal("successful round must reset readiness")
	}
}

func TestReadinessGateFailsAfterRenewDeadline(t *testing.T) {
	start := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	g := newReadinessGate(start, 10*time.Second)

	if g.failed(start.Add(4 * time.Second)) {
		t.Fatal("failure within renew deadline must not fail readiness")
	}
	if !g.failed(start.Add(10 * time.Second)) {
		t.Fatal("two failures spanning the renew deadline must fail readiness")
	}
	g.succeeded(start.Add(11 * time.Second))
	if g.failed(start.Add(12 * time.Second)) {
		t.Fatal("successful round must clear the renew-deadline readiness failure")
	}
}
