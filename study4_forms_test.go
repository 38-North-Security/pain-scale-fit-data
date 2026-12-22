package main

import (
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
)

// study4FormsTestData holds the forms fitted to the real data, computed once
// for the tests of this file.
var study4FormsTestData struct {
	once sync.Once
	res  *study4FormsResult
	err  error
}

// study4FormsTestResult returns the forms fitted to the real data. Under the
// race detector the leave-one-out figures are not computed, as in the other
// tests of the fits.
func study4FormsTestResult(t *testing.T) *study4FormsResult {
	t.Helper()
	findings := study4TestFindings(t)
	study4FormsTestData.once.Do(func() { study4FormsTestData.res, study4FormsTestData.err = study4Forms(findings, !raceDetector) })
	if study4FormsTestData.err != nil {
		t.Fatal(study4FormsTestData.err)
	}
	return study4FormsTestData.res
}

// TestStudy4FormsPositiveControls holds the four positive controls of the
// forms on the real data. At factor 1 the scaled-offset form gives the fit
// of the changed model after the changes that the sensitivity analysis
// reports on each set of labels.
func TestStudy4FormsPositiveControls(t *testing.T) {
	lines := study4FormsTestResult(t).controls
	if len(lines) != 4 {
		t.Fatalf("%d control lines, want 4", len(lines))
	}
	for i, wants := range [][]string{
		{
			"Positive control 1 of the forms: at factor 1 the scaled-offset form gives the score of the changed model after the changes for each of the 135 findings, to 1e-09",
			"on the published panel labels 114 exact matches, 21 overestimates, 0 underestimates and an ordinal loss of ",
			" at 0.1500, 0.3362, 0.4648",
			"on the panel labels of arm 3 of Study 5 58 exact matches, 63 overestimates, 0 underestimates and an ordinal loss of 90 at 0.0524, 0.2105, 0.2595",
		},
		{"Positive control 2 of the forms: ", "for each of the 135 findings at 0.1500, 0.3362, 0.4714 and at the thresholds of the fit"},
		{"Positive control 3 of the forms: ", "for each of the 135 findings, to 1e-09."},
		{"Positive control 4 of the forms: the search ends, ", "a second run from each result changes no parameter."},
	} {
		for _, want := range wants {
			if !strings.Contains(lines[i], want) {
				t.Errorf("positive control %d of the forms: %q holds no %q", i+1, lines[i], want)
			}
		}
	}
}

// TestStudy4FormsRangeControl holds positive control 2 finding by finding:
// with every range from Minimal to Debilitating, the range form gives each of
// the 135 findings the level of the changed model after the changes at its
// installed thresholds. One finding is pinned to its level by id.
func TestStudy4FormsRangeControl(t *testing.T) {
	defs := study4FormDefs()
	s, err := study4NewFormSet(study4TestFindings(t), study4Published, defs)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.items) != study5FindingCount {
		t.Fatalf("%d findings, want %d", len(s.items), study5FindingCount)
	}
	const pinnedID, pinnedLevel = "G30", 1
	for i, x := range s.items {
		got := s.level(defs, study4FormRange, study4Params{}, changedModelThresholds, i)
		if want := changedModelThresholds.predictRank(study5Norm(x.changed)); got != want {
			t.Errorf("positive control 2: the range form gives %s for %s, the changed model after the changes %s", rankWord[got], x.f.ID, rankWord[want])
		}
		if x.f.ID == pinnedID && got != pinnedLevel {
			t.Errorf("positive control 2: the range form with every range from Minimal to Debilitating gives %s for %s, want %s",
				rankWord[got], pinnedID, rankWord[pinnedLevel])
		}
	}
}

// study4TestFormsFits is the fit of each score to each set of labels, from
// the first run: the set of labels, the score, the parameters in the order of
// study4ClassOrder, the thresholds, the four counts, the passes of the
// search and the figures on the other set of labels. study4TestFormsFactors
// is the fit of the scaled-offset form at each factor, and
// study4TestFormsLOO the leave-one-out counts and the verdicts, which the run
// with the race detector does not compute.
var (
	study4TestFormsFits = []string{
		"0 0: n/a; n/a; n/a; n/a; n/a; n/a; n/a | 0.1500, 0.3362, 0.4648 | exact 114 over 21 under 0 loss 21 | passes 0 settled false | other set exact 57 over 35 under 29 loss 69",
		"0 1: 1; 1; 1; 1; 1; 1; 1 | 0.1500, 0.3362, 0.4648 | exact 114 over 21 under 0 loss 21 | passes 0 settled false | other set exact 57 over 35 under 29 loss 69",
		"0 2: 1.00; 1.25; 1.25; 1.00; 1.00; 0.75; 0.75 | 0.1643, 0.3190, 0.4595 | exact 116 over 19 under 0 loss 19 | passes 3 settled true | other set exact 57 over 34 under 30 loss 68",
		"0 3: minimal to debilitating; minimal to debilitating; minimal to debilitating; minimal to debilitating; minimal to debilitating; minimal to debilitating; minimal to debilitating | 0.1500, 0.3362, 0.4648 | exact 114 over 21 under 0 loss 21 | passes 1 settled true | other set exact 57 over 35 under 29 loss 69",
		"1 0: n/a; n/a; n/a; n/a; n/a; n/a; n/a | 0.0524, 0.2105, 0.2595 | exact 58 over 63 under 0 loss 90 | passes 0 settled false | other set exact 39 over 96 under 0 loss 122",
		"1 1: 8; 8; 8; 8; 8; 8; 8 | 0.0000, 0.2310, 0.4238 | exact 64 over 57 under 0 loss 65 | passes 0 settled false | other set exact 60 over 72 under 3 loss 95",
		"1 2: 1.00; 1.25; 1.50; 1.25; 1.00; 0.25; 0.50 | 0.0732, 0.2429, 0.2911 | exact 78 over 43 under 0 loss 47 | passes 3 settled true | other set exact 53 over 69 under 13 loss 91",
		"1 3: minimal to debilitating; minimal to debilitating; disruptive to debilitating; minimal to debilitating; minimal to debilitating; minimal to minimal; narrow to narrow | 0.1929, 0.2381, 0.2548 | exact 82 over 39 under 0 loss 44 | passes 2 settled true | other set exact 49 over 68 under 18 loss 105",
	}
	study4TestFormsFactors = []string{
		"0 factor 1: 0.1500, 0.3362, 0.4648 exact 114 over 21 under 0 loss 21",
		"0 factor 2: 0.0571, 0.2702, 0.4655 exact 90 over 45 under 0 loss 46",
		"0 factor 3: 0.0000, 0.1786, 0.4657 exact 67 over 68 under 0 loss 75",
		"0 factor 4: 0.0000, 0.0738, 0.4600 exact 57 over 78 under 0 loss 91",
		"0 factor 6: 0.0000, 0.0000, 0.4657 exact 36 over 99 under 0 loss 134",
		"0 factor 8: 0.0000, 0.0000, 0.4624 exact 36 over 99 under 0 loss 137",
		"1 factor 1: 0.0524, 0.2105, 0.2595 exact 58 over 63 under 0 loss 90",
		"1 factor 2: 0.0000, 0.2462, 0.2833 exact 61 over 60 under 0 loss 71",
		"1 factor 3: 0.0000, 0.2443, 0.3089 exact 62 over 59 under 0 loss 68",
		"1 factor 4: 0.0000, 0.2310, 0.3252 exact 61 over 60 under 0 loss 69",
		"1 factor 6: 0.0000, 0.2310, 0.3690 exact 63 over 58 under 0 loss 66",
		"1 factor 8: 0.0000, 0.2310, 0.4238 exact 64 over 57 under 0 loss 65",
	}
	study4TestFormsLOO = []string{
		"0 0: exact 112 under 1 candidate false",
		"0 1: exact 112 under 1 candidate true",
		"0 2: exact 110 under 1 candidate false",
		"0 3: exact 111 under 2 candidate false",
		"1 0: exact 54 under 3 candidate false",
		"1 1: exact 61 under 2 candidate true",
		"1 2: exact 70 under 5 candidate false",
		"1 3: exact 78 under 3 candidate true",
	}
)

// TestStudy4FormsFigures holds the fit of each score to each set of labels to
// the figures of the first run.
func TestStudy4FormsFigures(t *testing.T) {
	res := study4FormsTestResult(t)
	if want := []int{135, 121}; !slices.Equal(res.sizes, want) {
		t.Fatalf("%v findings in the sets of labels, want %v", res.sizes, want)
	}
	var fits, factors, loo []string
	for _, rs := range res.results {
		for _, r := range rs {
			f, c := r.fit.fit, r.cross
			fits = append(fits, fmt.Sprintf("%d %d: %s | %s | exact %d over %d under %d loss %d | passes %d settled %v | other set exact %d over %d under %d loss %d",
				r.labels, r.form, strings.Join(res.paramValues(r), "; "), residualTriple(f.t), f.exact, f.over, f.under, f.loss,
				r.fit.passes, r.fit.settled, c.exact, c.over, c.under, c.loss))
			loo = append(loo, fmt.Sprintf("%d %d: exact %d under %d candidate %v", r.labels, r.form, r.looExact, r.looUnder, r.candidate))
			for v, e := range r.fit.each {
				if r.form == study4FormScaled {
					factors = append(factors, fmt.Sprintf("%d factor %s: %s exact %d over %d under %d loss %d",
						r.labels, res.defs[r.form].values[v], residualTriple(e.t), e.exact, e.over, e.under, e.loss))
				}
			}
		}
	}
	if !slices.Equal(fits, study4TestFormsFits) {
		t.Errorf("the fits are\n%s\nwant\n%s", study4TestQuote(fits), study4TestQuote(study4TestFormsFits))
	}
	if !slices.Equal(factors, study4TestFormsFactors) {
		t.Errorf("the scaled-offset form at each factor is\n%s\nwant\n%s", study4TestQuote(factors), study4TestQuote(study4TestFormsFactors))
	}
	if !raceDetector && !slices.Equal(loo, study4TestFormsLOO) {
		t.Errorf("the leave-one-out figures are\n%s\nwant\n%s", study4TestQuote(loo), study4TestQuote(study4TestFormsLOO))
	}
}

// TestStudy4FormsPrint holds the headings of the printed forms.
func TestStudy4FormsPrint(t *testing.T) {
	res := study4FormsTestResult(t)
	out := captureStdout(t, func() { printStudy4Forms(res) })
	for _, want := range []string{
		"\n## Analysis 3. Three Classification-First Forms of the Score\n", "\nPositive control 4 of the forms: ",
		"\n### Classification-First Forms, published panel labels\n\n135 findings.\n",
		"\n### Classification-First Forms, panel labels of arm 3 of Study 5\n\n121 findings.\n",
		"\n### Parameters of the Weight Form and the Range Form\n", "\n| Passes of the search | ",
		"\n### Figures Across the Two Sets of Labels\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output holds no %q", want)
		}
	}
}

// TestStudy4FormValues holds the visit order of step 2, the values of each
// parameter in the order of the tie rule of step 3, and the start of the
// search as the first value.
func TestStudy4FormValues(t *testing.T) {
	if want := []string{
		"Boundary Asset", "ID, Secrets & Control", "Multi-Tenant Federal Data Store", "Single-Tenant Federal Data Store",
		"Fed Processing", "Non-Fed Processing", "Ancillary",
	}; !slices.Equal(study4ClassOrder, want) || len(study4Params{}) != len(want) {
		t.Fatalf("the visit order is %v for %d parameters, want %v", study4ClassOrder, len(study4Params{}), want)
	}
	defs := study4FormDefs()
	r := func(lo, hi int) string { return study4Range{lo, hi}.String() }
	for k, want := range map[int][]string{
		study4FormScaled: {"1", "2", "3", "4", "6", "8"},
		study4FormWeight: {"1.00", "0.75", "1.25", "0.50", "1.50", "0.25", "1.75", "2.00"},
		study4FormRange:  {r(0, 3), r(0, 2), r(1, 3), r(0, 1), r(1, 2), r(2, 3), r(0, 0), r(1, 1), r(2, 2), r(3, 3)},
	} {
		if got := defs[k].values; !slices.Equal(got, want) {
			t.Errorf("the values of the %s are %v, want %v", study4FormNames[k], got, want)
		}
	}
	if got := study4Ranges()[0]; got != study4FullRange {
		t.Errorf("the search starts the range form at %v, want %v", got, study4FullRange)
	}
}

// study4TestFinding returns a hand-built finding whose changed model after
// the changes adds only the base and a classification offset of zero.
func study4TestFinding(id, class string, base float64, label int) study4Finding {
	return study4Finding{
		f: study5Finding{ID: id, Classification: class}, class: study5Classes[class], labels: [2]int{label, label},
		terms: [2][]float64{{base, 0, 0}, {base, 0}}, changed: base,
	}
}

// TestStudy4FormsWeightSearch runs the search of the weight form on four
// hand-built findings. The first pass raises the weight of Boundary Asset to
// 1.75 (1.75 and 2.00 tie and 1.75 is nearer 1.00), keeps 1.00 for Fed
// Processing where 0.75 and 1.00 tie, and lowers the weight of Ancillary to
// 0.25. The classifications with no finding keep 1.00. The second pass
// changes no parameter.
func TestStudy4FormsWeightSearch(t *testing.T) {
	findings := []study4Finding{
		study4TestFinding("B1", study5ClassBoundary, 4, 3),
		study4TestFinding("N1", study5ClassNonFedProc, 3, 1),
		study4TestFinding("N2", study5ClassFedProc, 6, 2),
		study4TestFinding("A1", study5ClassAncillary, 9, 0),
	}
	for _, c := range []struct{ weight, want float64 }{{0.5, 2}, {1.5, 6}} {
		if got := study4WeightScalar(&findings[0], c.weight); math.Abs(got-c.want) > study4Tolerance {
			t.Errorf("the weight form at %.2f gives %.4f for a base of 4, want %.4f", c.weight, got, c.want)
		}
	}
	defs := study4FormDefs()
	s, err := study4NewFormSet(findings, study4Published, defs)
	if err != nil {
		t.Fatal(err)
	}
	f := s.fitForm(defs, study4FormWeight, s.all(), study4Params{})
	var got []string
	for _, v := range f.params {
		got = append(got, defs[study4FormWeight].values[v])
	}
	if want := []string{"1.75", "1.00", "1.00", "1.00", "1.00", "1.00", "0.25"}; !slices.Equal(got, want) {
		t.Errorf("the weights are %v, want %v", got, want)
	}
	if f.passes != 2 || !f.settled || f.fit.exact != 4 || f.fit.loss != 0 {
		t.Errorf("passes %d, settled %v, exact %d, loss %d, want 2, true, 4 and 0", f.passes, f.settled, f.fit.exact, f.fit.loss)
	}
}

// TestStudy4FormsRangeLimits holds a range that raises a level and a range
// that lowers one, a range that ends below a label as a value with no
// thresholds, and the search of the range form on three hand-built findings:
// it takes Minimal to Minimal for Boundary Asset and keeps Minimal to
// Debilitating for Ancillary, whose ranges that end below Debilitating have no
// thresholds.
func TestStudy4FormsRangeLimits(t *testing.T) {
	points := []labeledPoint{{id: "raised", norm: 0.05, rank: 1}, {id: "lowered", norm: 0.9, rank: 2}}
	tr := triple{0.1, 0.2, 0.3}
	if f := study4RangeAt(points, []study4Range{{1, 3}, {0, 2}}, tr); f.exact != 2 || f.over != 0 || f.under != 0 {
		t.Errorf("the ranges give exact %d, over %d, under %d, want 2, 0 and 0", f.exact, f.over, f.under)
	}
	if f := study5At(points, tr); f.under != 1 || f.over != 1 {
		t.Errorf("without the ranges the thresholds give over %d and under %d, want 1 and 1", f.over, f.under)
	}
	if f := study4RangeFit(points, []study4Range{study4FullRange, {0, 1}}); f.feasible {
		t.Errorf("a range that ends below the label of its finding has thresholds %s", residualTriple(f.t))
	}
	findings := []study4Finding{
		study4TestFinding("A1", study5ClassAncillary, 2, 3),
		study4TestFinding("A2", study5ClassAncillary, 3, 3),
		study4TestFinding("B1", study5ClassBoundary, 9, 0),
	}
	defs := study4FormDefs()
	s, err := study4NewFormSet(findings, study4Published, defs)
	if err != nil {
		t.Fatal(err)
	}
	f := s.fitForm(defs, study4FormRange, s.all(), study4Params{})
	full, minimal := study4FullRange.String(), study4Range{0, 0}.String()
	if got, want := [2]string{defs[study4FormRange].values[f.params[0]], defs[study4FormRange].values[f.params[6]]}, [2]string{minimal, full}; got != want {
		t.Errorf("the ranges of Boundary Asset and Ancillary are %v, want %v", got, want)
	}
	if f.fit.exact != 3 || f.fit.loss != 0 || !f.settled {
		t.Errorf("exact %d, loss %d, settled %v, want 3, 0 and true", f.fit.exact, f.fit.loss, f.settled)
	}
}

// TestStudy4Choose holds the rule of step 3 on fits built by hand.
func TestStudy4Choose(t *testing.T) {
	fit := func(loss, exact int) study5Fit { return study5Fit{feasible: true, loss: loss, exact: exact} }
	none := study5Fit{}
	for _, c := range []struct {
		name          string
		fits          []study5Fit
		current, want int
	}{
		{"a tie at a visit keeps the current value", []study5Fit{fit(3, 5), fit(4, 9), fit(3, 5)}, 2, 2},
		{"a current value not among the equal values gives way to the first of them", []study5Fit{fit(4, 5), fit(3, 5), fit(3, 5)}, 0, 1},
		{"the most exact matches break a tie in the ordinal loss", []study5Fit{fit(3, 5), fit(3, 6)}, 0, 1},
		{"a value with no thresholds is not taken", []study5Fit{fit(2, 1), none, fit(5, 9)}, 2, 0},
		{"with no value that has thresholds the current value is kept", []study5Fit{none, none}, 1, 1},
		{"with no current value the first of the equal values is taken", []study5Fit{fit(1, 1), fit(1, 1)}, -1, 0},
	} {
		if got := study4Choose(c.fits, c.current); got != c.want {
			t.Errorf("%s: value %d, want %d", c.name, got, c.want)
		}
	}
}

// TestStudy4RangeFitEqualsReference holds study4RangeFit equal to
// residualZeroUnder with every range from Minimal to Debilitating, and equal
// to an exhaustive search over every triple of cuts with limited levels, on
// 300 seeded random sets of 1 to 30 points whose scores take 12 values.
func TestStudy4RangeFitEqualsReference(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261221, 4))
	ranges := study4Ranges()
	limitedFeasible := 0
	for trial := 0; trial < 300; trial++ {
		n := 1 + rng.IntN(30)
		points, full, limited := make([]labeledPoint, n), make([]study4Range, n), make([]study4Range, n)
		for i := range points {
			points[i] = labeledPoint{id: fmt.Sprint(i), norm: float64(rng.IntN(12)) / 11, rank: rng.IntN(len(rankWord))}
			full[i], limited[i] = study4FullRange, ranges[rng.IntN(len(ranges))]
			if limited[i].hi < points[i].rank && rng.IntN(5) > 0 {
				limited[i] = study4FullRange
			}
		}
		if got, want := study4RangeFit(points, full), residualZeroUnder(points); !study4SameFit(got, want) {
			t.Fatalf("trial %d, full ranges: %+v, residualZeroUnder %+v", trial, got, want)
		}
		got, want := study4RangeFit(points, limited), study4TestRangeReference(points, limited)
		if !study4SameFit(got, want) {
			t.Fatalf("trial %d, limited ranges: %+v, the exhaustive search %+v", trial, got, want)
		}
		if got.feasible {
			limitedFeasible++
		}
	}
	if limitedFeasible < 100 {
		t.Errorf("%d trials with limited ranges have thresholds, want at least 100", limitedFeasible)
	}
}

// study4TestRangeReference fits the thresholds of points under ranges by
// trying every triple of cuts: no underestimate, the smallest ordinal loss,
// then the largest sum of the distances to the nearest score, then the first
// triple found.
func study4TestRangeReference(points []labeledPoint, ranges []study4Range) study5Fit {
	for i, p := range points {
		if ranges[i].hi < p.rank {
			return study5Fit{loo: math.NaN()}
		}
	}
	cuts := candidateCuts(points)
	norms := make([]float64, len(points))
	for i, p := range points {
		norms[i] = p.norm
	}
	best, bestMargin := study5Fit{loss: math.MaxInt, loo: math.NaN()}, -1.0
	for a := range cuts {
		for b := a; b < len(cuts); b++ {
			for c := b; c < len(cuts); c++ {
				tr := triple{cuts[a], cuts[b], cuts[c]}
				f := study4RangeAt(points, ranges, tr)
				if f.under > 0 || f.loss > best.loss {
					continue
				}
				if m := nearest(norms, tr.narrow) + nearest(norms, tr.disruptive) + nearest(norms, tr.debilitating); f.loss < best.loss || m > bestMargin {
					best, bestMargin = f, m
				}
			}
		}
	}
	return best
}
