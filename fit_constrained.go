package main

import (
	"fmt"
	"math"
)

// The carried refit acceptance bar (refinement campaign, walkthrough F10
// decision "carry the current bar unchanged"): a compliant triple has zero
// under-calls, at most barMismatch exact mismatches, and ordinal loss at most
// barOrdinal — the same margins the locked calibration shipped with, NOT
// scaled as the set grows.
const (
	barMismatch = 12
	barOrdinal  = 14
)

// fitBestConstrained is the U7 zero-under-call constrained search: the same
// exhaustive monotone-triple enumeration as fitBest, restricted to triples
// that under-call NO finding (predicted rank below consensus rank). Among the
// compliant triples it minimizes ordinal loss, then maximizes boundary margin.
// A compliant triple always exists (all three cuts below the lowest scalar
// predicts everything debilitating, which can only over-call), so the
// fit-holds/fit-breaks fork is decided by the returned loss against the bar —
// a mechanical output, never owner judgment over an unconstrained optimum.
func fitBestConstrained(points []labeledPoint) (best triple, ordinal, mismatch int) {
	cuts := candidateCuts(points)
	norms := make([]float64, len(points))
	for i, p := range points {
		norms[i] = p.norm
	}
	bestOrd, bestMis := math.MaxInt, math.MaxInt
	bestMargin := -1.0
	for a := 0; a < len(cuts); a++ {
		for b := a; b < len(cuts); b++ {
			for c := b; c < len(cuts); c++ {
				t := triple{cuts[a], cuts[b], cuts[c]}
				if underCalls(points, t) > 0 {
					continue
				}
				ord, mis := score(points, t)
				if ord > bestOrd {
					continue
				}
				margin := nearest(norms, t.narrow) + nearest(norms, t.disruptive) + nearest(norms, t.debilitating)
				if ord < bestOrd || margin > bestMargin {
					bestOrd, bestMis, bestMargin, best = ord, mis, margin, t
				}
			}
		}
	}
	return best, bestOrd, bestMis
}

func underCalls(points []labeledPoint, t triple) int {
	n := 0
	for _, p := range points {
		if t.predictRank(p.norm) < p.rank {
			n++
		}
	}
	return n
}

// loocvConstrained mirrors loocv under the constrained search, so the bar's
// "LOO no worse than training" condition compares like with like.
func loocvConstrained(points []labeledPoint) float64 {
	if len(points) < 3 {
		return math.NaN()
	}
	correct := 0
	for i := range points {
		train := make([]labeledPoint, 0, len(points)-1)
		train = append(train, points[:i]...)
		train = append(train, points[i+1:]...)
		t, _, _ := fitBestConstrained(train)
		if t.predictRank(points[i].norm) == points[i].rank {
			correct++
		}
	}
	return float64(correct) / float64(len(points))
}

// reportConstrained prints the U7 verdict block: the constrained optimum, its
// loss against the carried bar, the delta from the locked DefaultPolicy
// triple, and every vector the locked triple matched that the constrained
// optimum flips — the honest-reporting content the campaign plan requires.
func reportConstrained(points []labeledPoint) {
	best, ord, mis := fitBestConstrained(points)
	n := len(points)
	trainAcc := float64(n-mis) / float64(n)
	loo := loocvConstrained(points)

	fmt.Println("\n=== U7 zero-under-call constrained refit ===")
	fmt.Printf("Constrained optimum: WordThresholds{Narrow: %.4f, Disruptive: %.4f, Debilitating: %.4f}\n",
		best.narrow, best.disruptive, best.debilitating)
	fmt.Printf("Loss: %d misclassified (bar <= %d)   ordinal %d (bar <= %d)   under-calls 0 by construction\n",
		mis, barMismatch, ord, barOrdinal)
	fmt.Printf("Training exact-match %.1f%%   LOOCV exact-match %.1f%% (bar: LOO no worse than training)\n",
		100*trainAcc, 100*loo)

	locked := lockedThresholds
	fmt.Printf("Delta from locked {%.4f, %.4f, %.4f}: narrow %+.4f | disruptive %+.4f | debilitating %+.4f\n",
		locked.narrow, locked.disruptive, locked.debilitating,
		best.narrow-locked.narrow, best.disruptive-locked.disruptive, best.debilitating-locked.debilitating)

	flips := 0
	for _, p := range points {
		if locked.predictRank(p.norm) == p.rank && best.predictRank(p.norm) != p.rank {
			if flips == 0 {
				fmt.Println("Previously-matched vectors the constrained optimum flips:")
			}
			flips++
			fmt.Printf("  %-5s norm %.3f  consensus %-12s -> predicted %s\n",
				p.id, p.norm, rankWord[p.rank], rankWord[best.predictRank(p.norm)])
		}
	}
	if flips == 0 {
		fmt.Println("Previously-matched vectors the constrained optimum flips: none")
	}

	holds := mis <= barMismatch && ord <= barOrdinal && (math.IsNaN(loo) || loo >= trainAcc)
	if holds {
		fmt.Println("VERDICT: FIT HOLDS — a compliant zero-under-call triple exists within the carried bar.")
	} else {
		fmt.Println("VERDICT: FIT BREAKS — no zero-under-call triple meets the carried bar;")
		fmt.Println("per the stage-2 rule the base-independent impact term (U8) is mandatory.")
		for _, reason := range breakReasons(mis, ord, trainAcc, loo) {
			fmt.Println("  " + reason)
		}
	}
}

func breakReasons(mis, ord int, trainAcc, loo float64) []string {
	var r []string
	if mis > barMismatch {
		r = append(r, fmt.Sprintf("- misclassified %d exceeds the bar (%d)", mis, barMismatch))
	}
	if ord > barOrdinal {
		r = append(r, fmt.Sprintf("- ordinal loss %d exceeds the bar (%d)", ord, barOrdinal))
	}
	if !math.IsNaN(loo) && loo < trainAcc {
		r = append(r, fmt.Sprintf("- LOOCV %.1f%% worse than training %.1f%%", 100*loo, 100*trainAcc))
	}
	return r
}
