package main

import (
	"fmt"
	"math"
	"path/filepath"
	"testing"
)

// The original golden set had 90 vectors. Four quadrant vectors joined it at
// the lock that set the denominator to 21.0; leaving them out gives back the
// original set's labels.
var quadrantIDs = map[string]bool{"G125": true, "G126": true, "G127": true, "G128": true}

// loadGolden joins the committed golden vectors with the four raters' labels
// and the adjudications. keep selects the vectors to fit; nil keeps all.
func loadGolden(t *testing.T, keep func(id string) bool) (vectors []fitVector, points []labeledPoint, kappa float64) {
	t.Helper()
	all, err := readFitVectors(filepath.Join(calibrationDataDir, "golden_vectors.json"))
	if err != nil {
		t.Fatalf("golden vectors: %v", err)
	}
	ratings, err := readRatings(filepath.Join(calibrationDataDir, "golden_ratings.json"))
	if err != nil {
		t.Fatalf("golden ratings: %v", err)
	}
	if len(ratings) != 4 {
		t.Fatalf("golden ratings carry %d raters, want 4", len(ratings))
	}
	adj := readAdjudication(filepath.Join(calibrationDataDir, "adjudication.json"))
	for _, v := range all {
		if keep == nil || keep(v.ID) {
			vectors = append(vectors, v)
		}
	}
	points, kappa, provisional, err := buildConsensus(vectors, ratings, adj)
	if err != nil {
		t.Fatalf("consensus: %v", err)
	}
	if len(provisional) != 0 {
		t.Fatalf("unadjudicated ties remain: %v", provisional)
	}
	return vectors, points, kappa
}

func f3(v float64) string  { return fmt.Sprintf("%.3f", v) }
func f4(v float64) string  { return fmt.Sprintf("%.4f", v) }
func pct(v float64) string { return fmt.Sprintf("%.1f%%", 100*v) }

func tripleText(tr triple) string {
	return fmt.Sprintf("{%s, %s, %s}", f4(tr.narrow), f4(tr.disruptive), f4(tr.debilitating))
}

// TestLockedGoldenFitReproduces fits the merged 94-vector golden set from the
// shipped files and holds every figure the calibration record states:
// the denominator 21.0, the triple {0.1095, 0.3083, 0.4924}, 84/94 exact
// (89.4%), leave-one-out 89.4%, Fleiss kappa 0.874, and no under-call.
func TestLockedGoldenFitReproduces(t *testing.T) {
	vectors, points, kappa := loadGolden(t, nil)
	if len(points) != 94 {
		t.Fatalf("golden set has %d vectors, want 94", len(points))
	}

	// The denominator: every normalized scalar is Adjusted / 21.0, clamped.
	for _, v := range vectors {
		if want := clamp01(v.Adjusted / maxImpactScalar); math.Abs(v.Normalized-want) > 1e-9 {
			t.Errorf("%s: normalized %v, want Adjusted %v / %.1f = %v", v.ID, v.Normalized, v.Adjusted, maxImpactScalar, want)
		}
	}

	if got := f3(kappa); got != "0.874" {
		t.Errorf("Fleiss kappa %s, want 0.874", got)
	}

	best, minOrd := fitBest(points)
	_, mismatch := score(points, best)
	cBest, cOrd, cMis := fitBestConstrained(points)
	t.Logf("golden 94: kappa %s, fitted %s, exact %d/94 (%s), ordinal %d; constrained %s, %d misclassified, ordinal %d",
		f3(kappa), tripleText(best), 94-mismatch, pct(float64(94-mismatch)/94), minOrd, tripleText(cBest), cMis, cOrd)

	want := tripleText(lockedThresholds)
	if want != "{0.1095, 0.3083, 0.4924}" {
		t.Fatalf("lockedThresholds reads %s, want {0.1095, 0.3083, 0.4924}", want)
	}
	if got := tripleText(best); got != want {
		t.Errorf("fitted triple %s, want the locked %s", got, want)
	}
	if got := tripleText(cBest); got != want {
		t.Errorf("constrained optimum %s, want the locked %s", got, want)
	}
	if exact := 94 - mismatch; exact != 84 {
		t.Errorf("exact match %d/94, want 84/94", exact)
	}
	if got := pct(84.0 / 94); got != "89.4%" {
		t.Errorf("84/94 renders as %s, want 89.4%%", got)
	}
	if raceDetector {
		t.Log("leave-one-out not run under -race (94 refits take minutes there); the run without -race asserts 89.4%")
	} else {
		loo := loocv(points)
		t.Logf("golden 94: leave-one-out %s", pct(loo))
		if got := pct(loo); got != "89.4%" {
			t.Errorf("leave-one-out %s, want 89.4%%", got)
		}
	}
	if cMis != 10 || cOrd != 10 {
		t.Errorf("constrained loss: %d misclassified, ordinal %d; want 10 and 10", cMis, cOrd)
	}
	if uc := underCalls(points, lockedThresholds); uc != 0 {
		t.Errorf("the locked triple under-calls %d vectors, want 0", uc)
	}
}

// TestOriginalNinetyVectorFitReproduces holds the figures of the first lock,
// fit on the original 90 vectors: Fleiss kappa 0.897 and 80/90 exact (88.9%).
// The 90 vectors' Adjusted scalars did not change when the denominator moved
// from 16.0 to 21.0, and a common scale keeps their order, so the exact-match
// count reproduces on the shipped normalized scalars.
func TestOriginalNinetyVectorFitReproduces(t *testing.T) {
	_, points, kappa := loadGolden(t, func(id string) bool { return !quadrantIDs[id] })
	if len(points) != 90 {
		t.Fatalf("original set has %d vectors, want 90", len(points))
	}
	best, minOrd := fitBest(points)
	_, mismatch := score(points, best)
	t.Logf("original 90: kappa %s, exact %d/90 (%s), ordinal %d",
		f3(kappa), 90-mismatch, pct(float64(90-mismatch)/90), minOrd)

	if got := f3(kappa); got != "0.897" {
		t.Errorf("Fleiss kappa %s, want 0.897", got)
	}
	if exact := 90 - mismatch; exact != 80 {
		t.Errorf("exact match %d/90, want 80/90", exact)
	}
	if got := pct(80.0 / 90); got != "88.9%" {
		t.Errorf("80/90 renders as %s, want 88.9%%", got)
	}
}
