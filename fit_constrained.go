package main

import (
	"fmt"
	"math"
)

// The carried refit acceptance bar, kept unchanged from the first fit:
// a compliant triple has zero
// under-calls, at most barMismatch exact mismatches, and ordinal loss at most
// barOrdinal — the same margins the published fit used, NOT
// scaled as the set grows.
const (
	barMismatch = 12
	barOrdinal  = 14
)

// fitBestConstrained is the zero-under-call constrained search: the same
// exhaustive monotone-triple enumeration as fitBest, restricted to triples
// that under-call NO finding (predicted rank below consensus rank). Among the
// compliant triples it minimizes ordinal loss, then maximizes boundary margin.
// When no point is limited, a compliant triple exists (all three cuts below
// the lowest scalar predicts everything debilitating, which can only
// over-call), so the fit-holds or fit-breaks fork is decided by the returned
// loss against the bar — a mechanical output, never owner judgment over an
// unconstrained optimum. A limited point labeled debilitating cannot be
// predicted at its label, so a set that holds one has no compliant triple,
// and the search returns the largest int as its ordinal loss.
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
		if t.predict(p) < p.rank {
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
		if t.predict(points[i]) == points[i].rank {
			correct++
		}
	}
	return float64(correct) / float64(len(points))
}

// reportConstrained prints the verdict block: the constrained optimum, its
// loss against the carried bar, the delta from lockedThresholds, and every
// vector that triple matched that the constrained optimum flips.
// lockedThresholds is the threshold triple of the frozen model, whose scores
// the vectors files record. It is not the installed triple
// (changedModelThresholds).
func reportConstrained(points []labeledPoint) {
	best, ord, mis := fitBestConstrained(points)
	fmt.Println("\n=== zero-under-call constrained refit ===")
	if ord == math.MaxInt {
		fmt.Println("No compliant triple: a limited point labeled debilitating cannot be predicted at its label.")
		return
	}
	n := len(points)
	trainAcc := float64(n-mis) / float64(n)
	loo := loocvConstrained(points)

	fmt.Printf("Constrained optimum: Thresholds{Narrow: %.4f, Disruptive: %.4f, Debilitating: %.4f}\n",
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
		if locked.predict(p) == p.rank && best.predict(p) != p.rank {
			if flips == 0 {
				fmt.Println("Previously-matched vectors the constrained optimum flips:")
			}
			flips++
			fmt.Printf("  %-5s norm %.3f  consensus %-12s -> predicted %s\n",
				p.id, p.norm, rankWord[p.rank], rankWord[best.predict(p)])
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
		fmt.Println("per the fit rule a base-independent impact term is mandatory.")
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
