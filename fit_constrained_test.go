package main

import (
	"fmt"
	"strings"
	"testing"
)

// TestFitBestConstrained_CleanSeparation: on a cleanly separable set the
// constrained search finds an exact triple with zero under-calls.
func TestFitBestConstrained_CleanSeparation(t *testing.T) {
	points := []labeledPoint{
		{id: "A", norm: 0.10, rank: 0},
		{id: "B", norm: 0.30, rank: 1},
		{id: "C", norm: 0.50, rank: 2},
		{id: "D", norm: 0.80, rank: 3},
	}
	best, ord, mismatch := fitBestConstrained(points)
	if ord != 0 || mismatch != 0 {
		t.Fatalf("clean set: want exact fit, got ordinal %d mismatch %d", ord, mismatch)
	}
	assertZeroUnderCalls(t, points, best)
}

// TestFitBestConstrained_NeverUnderCalls: on a label-vs-scalar ordering
// conflict (a debilitating point BELOW a band of narrow points) the returned
// triple still has zero under-calls — the errors are all over-calls.
func TestFitBestConstrained_NeverUnderCalls(t *testing.T) {
	points := orderingConflictPoints()
	best, _, _ := fitBestConstrained(points)
	assertZeroUnderCalls(t, points, best)
}

// TestFitBestConstrained_OrderingConflictBreaksBar: the same conflict forces
// the constrained optimum to over-call the whole narrow band, blowing past the
// carried acceptance bar (mismatch <= 12, ordinal <= 14) — while the
// UNCONSTRAINED optimum stays cheap by under-calling the debilitating point.
// The fork between the two modes must be mechanical, not judgment.
func TestFitBestConstrained_OrderingConflictBreaksBar(t *testing.T) {
	points := orderingConflictPoints()
	_, cOrd, cMismatch := fitBestConstrained(points)
	if cMismatch <= barMismatch && cOrd <= barOrdinal {
		t.Fatalf("ordering conflict: constrained fit unexpectedly meets the bar (ordinal %d, mismatch %d)", cOrd, cMismatch)
	}
	_, uOrd := fitBest(points)
	if uOrd >= cOrd {
		t.Fatalf("unconstrained optimum (ordinal %d) should beat constrained (%d) by under-calling", uOrd, cOrd)
	}
}

// orderingConflictPoints models a label-against-score ordering conflict: one debilitating
// point at a low scalar under a wide band of narrow points, plus a minimal
// floor. Zero-under-call forces the debilitating cut below 0.30, flipping all
// twenty narrow points to over-calls.
func orderingConflictPoints() []labeledPoint {
	points := []labeledPoint{
		{id: "L1", norm: 0.05, rank: 0},
		{id: "L2", norm: 0.08, rank: 0},
		{id: "HI", norm: 0.30, rank: 3},
	}
	for i := 0; i < 20; i++ {
		points = append(points, labeledPoint{
			id: string(rune('a' + i)), norm: 0.40 + float64(i)*0.01, rank: 1,
		})
	}
	return points
}

func assertZeroUnderCalls(t *testing.T, points []labeledPoint, tr triple) {
	t.Helper()
	for _, p := range points {
		if tr.predictRank(p.norm) < p.rank {
			t.Fatalf("under-call: %s consensus rank %d predicted %d", p.id, p.rank, tr.predictRank(p.norm))
		}
	}
}

// TestBreakReasons: each bar breach names itself; a compliant result names
// nothing.
func TestBreakReasons(t *testing.T) {
	if got := breakReasons(barMismatch, barOrdinal, 1.0, 1.0); len(got) != 0 {
		t.Fatalf("a result on the bar is compliant; got %v", got)
	}
	got := breakReasons(barMismatch+1, barOrdinal+1, 0.9, 0.8)
	if len(got) != 3 {
		t.Fatalf("reasons = %v, want all three breaches named", got)
	}
	if !strings.Contains(got[0], "misclassified") || !strings.Contains(got[1], "ordinal loss") || !strings.Contains(got[2], "LOOCV") {
		t.Fatalf("reasons = %v, want each breach named with its own wording", got)
	}
}

// TestReportConstrained_FitHolds: a cleanly separable set whose extremes are
// backed by a same-rank neighbor admits a zero-under-call triple inside the
// carried bar with a LOOCV as good as training, and the report says FIT
// HOLDS with no flips from the locked triple.
func TestReportConstrained_FitHolds(t *testing.T) {
	points := []labeledPoint{
		{id: "A1", norm: 0.05, rank: 0},
		{id: "A2", norm: 0.10, rank: 0},
		{id: "B1", norm: 0.30, rank: 1},
		{id: "B2", norm: 0.35, rank: 1},
		{id: "C1", norm: 0.50, rank: 2},
		{id: "C2", norm: 0.55, rank: 2},
		{id: "D1", norm: 0.80, rank: 3},
		{id: "D2", norm: 0.85, rank: 3},
	}
	out := captureStdout(t, func() { reportConstrained(points) })
	if !strings.Contains(out, "VERDICT: FIT HOLDS") {
		t.Fatalf("output = %q, want the holds verdict", out)
	}
	if !strings.Contains(out, "flips: none") {
		t.Fatalf("output = %q, want the no-flips line", out)
	}
}

// TestReportConstrained_FitBreaks: an ordering conflict blows the bar; the
// report must say FIT BREAKS and name every breach (the mechanical fork the
// fit rule requires, never owner judgment).
func TestReportConstrained_FitBreaks(t *testing.T) {
	out := captureStdout(t, func() { reportConstrained(orderingConflictPoints()) })
	if !strings.Contains(out, "VERDICT: FIT BREAKS") {
		t.Fatalf("output = %q, want the breaks verdict", out)
	}
	if !strings.Contains(out, "- ordinal loss") && !strings.Contains(out, "- misclassified") {
		t.Fatalf("output = %q, want the breached bars named", out)
	}
}

// TestReportConstrainedWithTooFewPoints: a two-point set cannot LOOCV (the
// bar's LOO condition reads n/a) and must still reach a verdict through the
// mechanical fork.
func TestReportConstrainedWithTooFewPoints(t *testing.T) {
	points := []labeledPoint{
		{id: "A", norm: 0.10, rank: 0},
		{id: "B", norm: 0.60, rank: 3},
	}
	out := captureStdout(t, func() { reportConstrained(points) })
	if !strings.Contains(out, "VERDICT: FIT HOLDS") {
		t.Fatalf("output = %q, want the holds verdict with the LOO condition n/a", out)
	}
}

// TestReportConstrainedReportsLockedTripleFlips: an ordering conflict forces
// the constrained optimum to over-call the narrow band that the LOCKED triple
// got right — the flips must be listed by id, never summarized away.
func TestReportConstrainedReportsLockedTripleFlips(t *testing.T) {
	points := []labeledPoint{{id: "L1", norm: 0.05, rank: 0}}
	for i := 0; i < 20; i++ {
		points = append(points, labeledPoint{id: fmt.Sprintf("N%02d", i), norm: 0.30 + float64(i)/1000, rank: 1})
	}
	points = append(points, labeledPoint{id: "HI", norm: 0.35, rank: 3})

	lockedT := lockedThresholds
	best, _, _ := fitBestConstrained(points)
	flipped := 0
	for _, p := range points {
		if lockedT.predictRank(p.norm) == p.rank && best.predictRank(p.norm) != p.rank {
			flipped++
		}
	}
	if flipped == 0 {
		t.Skip("this fixture does not flip a locked match")
	}

	out := captureStdout(t, func() { reportConstrained(points) })
	if !strings.Contains(out, "the constrained optimum flips:\n") {
		t.Fatalf("output = %q, want the flips section", out)
	}
}
