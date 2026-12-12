package main

import (
	"math"
	"slices"
	"testing"
)

// TestImpactBaseRecomputesTheAdjustedScore holds the first row of the
// impact-only base test, which adds every term to the CVSS base score, equal
// to the adjusted score that the vectors file records for each finding of
// the main labeled set. A term that impactBaseScalar leaves out, or adds in
// another order, moves at least one finding off its recorded score.
func TestImpactBaseRecomputesTheAdjustedScore(t *testing.T) {
	findings, err := readImpactBaseFindings(study5SheetDataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 94 {
		t.Fatalf("the main labeled set holds %d findings, want 94", len(findings))
	}
	model := impactBaseVariants[0]
	if model.base != impactBaseCVSS || model.terms != impactBaseTermsAll {
		t.Fatalf("the first variant is %+v, want the CVSS base score with every term", model)
	}
	for _, f := range findings {
		got, err := impactBaseScalar(f, model)
		if err != nil {
			t.Fatal(err)
		}
		if got != f.Adjusted {
			t.Errorf("finding %s: recomputed adjusted score %v, recorded %v", f.ID, got, f.Adjusted)
		}
	}
}

// impactBaseWant is the row of the fit record for one variant. loo is the
// leave-one-out accuracy of the zero-underestimate fit, in percent.
type impactBaseWant struct {
	exact, loss int
	loo         float64
	freeExact   int
	freeUnder   int
	freeLoss    int
}

// TestImpactBaseFigures holds the eight rows of the impact-only base test
// equal to the figures that the fit record states. The fit with
// underestimates permitted is computed without its leave-one-out figure,
// which the record does not state. Under the race detector the test skips
// the leave-one-out figures and logs the skip.
func TestImpactBaseFigures(t *testing.T) {
	zeroUnder := func(points []labeledPoint) study5Fit {
		if raceDetector {
			tr, _, _ := fitBestConstrained(points)
			return study5At(points, tr)
		}
		return study5FitZeroUnder(points)
	}
	free := func(points []labeledPoint) study5Fit {
		tr, _ := fitBest(points)
		return study5At(points, tr)
	}
	rows, err := impactBaseRows(study5SheetDataDir, study5Fitter{zeroUnder: zeroUnder, free: free})
	if err != nil {
		t.Fatal(err)
	}
	want := []impactBaseWant{
		{84, 10, 89.4, 84, 0, 10},
		{25, 104, 24.5, 71, 8, 24},
		{22, 96, 22.3, 59, 27, 38},
		{53, 41, 53.2, 81, 6, 13},
		{67, 27, 68.1, 81, 5, 13},
		{47, 48, 46.8, 73, 5, 21},
		{51, 44, 52.1, 76, 8, 18},
		{84, 10, 88.3, 86, 1, 8},
	}
	if len(rows) != len(want) {
		t.Fatalf("%d rows, want %d", len(rows), len(want))
	}
	if raceDetector {
		t.Log("race detector: the leave-one-out figures are skipped")
	}
	for i, r := range rows {
		w, z, f := want[i], r.zeroUnder, r.free
		if r.n != 94 {
			t.Errorf("%s: %d findings, want 94", r.variant.name, r.n)
		}
		if !z.feasible || z.exact != w.exact || z.loss != w.loss || z.under != 0 {
			t.Errorf("%s: zero-underestimate fit exact %d, loss %d, under %d, want %d, %d, 0",
				r.variant.name, z.exact, z.loss, z.under, w.exact, w.loss)
		}
		if !raceDetector {
			if got := math.Round(1000*z.loo) / 10; got != w.loo {
				t.Errorf("%s: leave-one-out accuracy %.1f%%, want %.1f%%", r.variant.name, got, w.loo)
			}
		}
		if f.exact != w.freeExact || f.under != w.freeUnder || f.loss != w.freeLoss {
			t.Errorf("%s: fit with underestimates permitted exact %d, under %d, loss %d, want %d, %d, %d",
				r.variant.name, f.exact, f.under, f.loss, w.freeExact, w.freeUnder, w.freeLoss)
		}
	}
	// The model and the CVSS base score with the four offsets removed
	// overestimate the same ten findings, and the second fit has the
	// thresholds that the fit record states.
	ten := []string{"G11", "G14", "G19", "G20", "G36", "G57", "G75", "G77", "G78", "G81"}
	for _, i := range []int{0, 7} {
		if !slices.Equal(rows[i].over, ten) {
			t.Errorf("%s: overestimated %v, want %v", rows[i].variant.name, rows[i].over, ten)
		}
	}
	got := rows[7].zeroUnder.t
	for _, c := range []struct {
		name      string
		got, want float64
	}{{"Narrow", got.narrow, 0.0798}, {"Disruptive", got.disruptive, 0.2704}, {"Debilitating", got.debilitating, 0.4671}} {
		if math.Round(10000*c.got)/10000 != c.want {
			t.Errorf("four offsets removed: the %s threshold is %.4f, want %.4f", c.name, c.got, c.want)
		}
	}
}
