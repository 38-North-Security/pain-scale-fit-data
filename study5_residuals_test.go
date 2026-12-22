package main

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// residualTestSteps is the number of steps of the greedy removal that the
// test computes. The command computes residualGreedySteps.
const residualTestSteps = 5

// residualTestFit formats the figures of a fit that the test compares.
func residualTestFit(f study5Fit) string {
	return fmt.Sprintf("exact %d over %d under %d loss %d thresholds %s", f.exact, f.over, f.under, f.loss, residualTriple(f.t))
}

// TestStudy5ResidualsFigures holds the figures of the residual study on the
// committed data to the figures of its first run. The first assertion is the
// positive control: the zero-underestimate fit of the changed model after the
// changes to the panel labels of arm 3. Under the race detector the
// leave-one-out figure is not computed, as in the other tests of the fits.
func TestStudy5ResidualsFigures(t *testing.T) {
	res, err := study5Residuals(fitDataDir, residualTestSteps, !raceDetector)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.findings) != 121 {
		t.Fatalf("%d findings with a panel label in arm 3, want 121", len(res.findings))
	}
	if got, want := residualTestFit(res.sets[residualSetZeroUnder].fit), "exact 58 over 63 under 0 loss 90 thresholds 0.0524, 0.2105, 0.2595"; got != want {
		t.Fatalf("positive control: the zero-underestimate fit is %q, want %q", got, want)
	}
	if want := [4]int{47, 8, 15, 51}; res.labels != want {
		t.Errorf("R1: panel labels by severity level %v, want %v", res.labels, want)
	}
	residualTestSets(t, res.sets)
	var under []string
	for _, f := range res.under {
		under = append(under, f.point.id)
	}
	if want := []string{"G03", "G16", "G18", "G20", "G35", "G36", "G37", "G38", "G48", "G77", "G81", "G83", "G89", "G101"}; !slices.Equal(under, want) {
		t.Errorf("R4: the fit with underestimates permitted underestimates %v, want %v", under, want)
	}
	if got, want := fmt.Sprintf("%d %s", res.withoutN, residualTestFit(res.without)), "107 exact 93 over 14 under 0 loss 24 thresholds 0.2714, 0.2714, 0.3643"; got != want {
		t.Errorf("R5: the fit without the findings of R4 is %q, want %q", got, want)
	}
	if got := residualLOO(res.without); !raceDetector && got != "86.9%" {
		t.Errorf("R5: the leave-one-out figure without the findings of R4 is %s, want 86.9%%", got)
	}
	var steps []string
	for _, s := range res.steps {
		steps = append(steps, fmt.Sprintf("%s %d %s", s.removed, s.n, residualTestFit(s.fit)))
	}
	if want := []string{
		"G03 120 exact 71 over 49 under 0 loss 76 thresholds 0.1500, 0.2105, 0.2595",
		"G20 119 exact 79 over 40 under 0 loss 67 thresholds 0.1767, 0.2105, 0.2595",
		"G81 118 exact 80 over 38 under 0 loss 59 thresholds 0.1767, 0.2500, 0.2595",
		"G111 117 exact 80 over 37 under 0 loss 56 thresholds 0.1767, 0.2500, 0.2595",
		"G132 116 exact 80 over 36 under 0 loss 53 thresholds 0.1767, 0.2500, 0.2595",
	}; !slices.Equal(steps, want) {
		t.Errorf("R5: the greedy removal is\n%v\nwant\n%v", steps, want)
	}
	if want := []residualSizes{
		{name: "overestimates at the zero-underestimate fit", n: 63, labelOnly: 16, baseOnly: 2, both: 2, neither: 43},
		{name: "exact matches at the zero-underestimate fit", n: 58, labelOnly: 14, baseOnly: 1, both: 3, neither: 40},
		{name: "mismatches at the installed thresholds", n: 65, labelOnly: 17, baseOnly: 3, both: 5, neither: 40},
	}; !slices.Equal(res.sizes, want) {
		t.Errorf("R8: the sizes are %+v, want %+v", res.sizes, want)
	}
	if want := [][4]int{{2, 1, 0, 8}, {1, 0, 0, 11}, {0, 1, 1, 21}, {1, 0, 3, 8}, {2, 2, 11, 3}, {21, 0, 0, 0}, {20, 4, 0, 0}}; !slices.Equal(res.classes, want) {
		t.Errorf("R9: the panel labels by asset classification are %v, want %v", res.classes, want)
	}
	out := captureStdout(t, func() { printResidualClasses(res) })
	if want := "\n| total | 47 | 8 | 15 | 51 | 121 | sum of the counts of the most common labels | 100 |\n"; !strings.Contains(out, want) {
		t.Errorf("R9: the table holds no row %q:\n%s", want, out)
	}
}

// TestResidualMostCommon holds the tie rule of the most common label: every
// level with the largest count, in the order of severity, and no level when
// every count is zero.
func TestResidualMostCommon(t *testing.T) {
	for _, c := range []struct {
		counts [4]int
		levels []int
		n      int
	}{
		{[4]int{2, 1, 0, 8}, []int{3}, 8},
		{[4]int{3, 3, 1, 0}, []int{0, 1}, 3},
		{[4]int{0, 4, 0, 4}, []int{1, 3}, 4},
		{[4]int{}, nil, 0},
	} {
		if levels, n := residualMostCommon(c.counts); !slices.Equal(levels, c.levels) || n != c.n {
			t.Errorf("%v: levels %v and count %d, want %v and %d", c.counts, levels, n, c.levels, c.n)
		}
	}
}

// residualTestSets holds the classification at the three threshold sets of
// the study to the figures of its first run.
func residualTestSets(t *testing.T, sets []residualSet) {
	t.Helper()
	want := []struct {
		fit               string
		table             [4][4]int
		overFar, underFar []string
	}{
		{
			"exact 58 over 63 under 0 loss 90 thresholds 0.0524, 0.2105, 0.2595",
			[4][4]int{{0, 30, 8, 9}, {0, 5, 2, 1}, {0, 0, 2, 13}, {0, 0, 0, 51}},
			[]string{"G23", "G24", "G26", "G27", "G28", "G29", "G30", "G34", "G50", "G58", "G63", "G80", "G128", "G92", "G97", "G111", "G121", "G132"},
			nil,
		},
		{
			"exact 93 over 14 under 14 loss 42 thresholds 0.2710, 0.2710, 0.3643",
			[4][4]int{{39, 0, 6, 2}, {7, 0, 1, 0}, {2, 0, 8, 5}, {1, 0, 4, 46}},
			[]string{"G30", "G34", "G50", "G58", "G63", "G92", "G111", "G132"},
			[]string{"G37", "G81", "G101"},
		},
		{
			"exact 56 over 34 under 31 loss 70 thresholds 0.1500, 0.3362, 0.4714",
			[4][4]int{{14, 31, 2, 0}, {1, 6, 1, 0}, {0, 7, 8, 0}, {0, 3, 20, 28}},
			[]string{"G58", "G63"},
			[]string{"G35", "G37", "G38"},
		},
	}
	if len(sets) != len(want) {
		t.Fatalf("R2: %d threshold sets, want %d", len(sets), len(want))
	}
	for i, w := range want {
		s := sets[i]
		if got := residualTestFit(s.fit); got != w.fit {
			t.Errorf("R2 %s: %q, want %q", s.name, got, w.fit)
		}
		if s.table != w.table {
			t.Errorf("R2 %s: panel label against predicted level %v, want %v", s.name, s.table, w.table)
		}
		if !slices.Equal(s.overFar, w.overFar) || !slices.Equal(s.underFar, w.underFar) {
			t.Errorf("R2 %s: two levels or more over %v and under %v, want over %v and under %v",
				s.name, s.overFar, s.underFar, w.overFar, w.underFar)
		}
	}
}

// TestResidualFitConstrainedEqualsReference holds the fits that count the
// points below each cut equal to fitBestConstrained and to fitBest, in the
// triple and the ordinal loss, on 300 seeded random sets of 1 to 40 points
// whose scores take 12 values, so that ties in the score and in the sum of
// margins occur. One set in ten holds a limited point, which
// residualFitSearch hands to the reference itself, so the test also holds a
// lower bound on the sets that the search of the counts fits.
func TestResidualFitConstrainedEqualsReference(t *testing.T) {
	// residualTestSearched is the lower bound on the sets with no limited
	// point: 270 of the 300.
	const residualTestSearched = 270
	r := rand.New(rand.NewPCG(20261221, 4))
	searched := 0
	for i := 0; i < 300; i++ {
		points := make([]labeledPoint, 1+r.IntN(40))
		for j := range points {
			points[j] = labeledPoint{id: fmt.Sprint(j), norm: float64(r.IntN(12)) / 11, rank: r.IntN(4), limited: i%10 == 9 && j == 0}
		}
		if !slices.ContainsFunc(points, func(p labeledPoint) bool { return p.limited }) {
			searched++
		}
		wantT, wantOrd, _ := fitBestConstrained(points)
		if gotT, gotOrd := residualFitConstrained(points); gotT != wantT || gotOrd != wantOrd {
			t.Fatalf("set %d of %d points, zero underestimates: %s with loss %d, want %s with loss %d",
				i, len(points), residualTriple(gotT), gotOrd, residualTriple(wantT), wantOrd)
		}
		wantT, wantOrd = fitBest(points)
		if gotT, gotOrd := residualFitFree(points); gotT != wantT || gotOrd != wantOrd {
			t.Fatalf("set %d of %d points, underestimates permitted: %s with loss %d, want %s with loss %d",
				i, len(points), residualTriple(gotT), gotOrd, residualTriple(wantT), wantOrd)
		}
	}
	if searched < residualTestSearched {
		t.Errorf("%d of the 300 sets have no limited point and are fitted by the search of the counts, want at least %d", searched, residualTestSearched)
	}
}

// TestResidualGreedyStepTieRule holds the tie rule of the greedy removal on
// hand-built points, in both orders of the points, so that neither the first
// nor the last of the tied removals wins by its position.
func TestResidualGreedyStepTieRule(t *testing.T) {
	cases := []struct {
		name        string
		points      []labeledPoint
		removed     string
		exact, loss int
	}{
		{
			// The removal of b or of z leaves two exact matches. The removal of
			// z leaves b overestimated by one level, the removal of b leaves z
			// overestimated by two, so z wins although b sorts first.
			name: "lower ordinal loss",
			points: []labeledPoint{
				{id: "p1", norm: 0.05, rank: 2}, {id: "p2", norm: 0.05, rank: 2},
				{id: "b", norm: 0.20, rank: 1}, {id: "z", norm: 0.10, rank: 0},
			},
			removed: "z", exact: 2, loss: 1,
		},
		{
			// The removal of x or of b leaves four exact matches and no loss,
			// so b wins because it sorts first.
			name: "id that sorts first",
			points: []labeledPoint{
				{id: "x", norm: 0.15, rank: 2}, {id: "a", norm: 0.10, rank: 0}, {id: "b", norm: 0.20, rank: 1},
				{id: "c", norm: 0.30, rank: 2}, {id: "d", norm: 0.40, rank: 3},
			},
			removed: "b", exact: 4, loss: 0,
		},
	}
	for _, c := range cases {
		for _, order := range []string{"given", "reversed"} {
			points := slices.Clone(c.points)
			if order == "reversed" {
				slices.Reverse(points)
			}
			i, fit, ok := residualGreedyStep(points)
			if !ok {
				t.Fatalf("%s, %s order: no removal leaves a fit", c.name, order)
			}
			if points[i].id != c.removed || fit.exact != c.exact || fit.loss != c.loss {
				t.Errorf("%s, %s order: removed %s with exact %d and loss %d, want %s with exact %d and loss %d",
					c.name, order, points[i].id, fit.exact, fit.loss, c.removed, c.exact, c.loss)
			}
		}
	}
}
