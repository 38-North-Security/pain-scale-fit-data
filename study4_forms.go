package main

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
)

// The amendment of 21 December 2026 to Part A of Study 4 adds three
// classification-first forms of the score of the changed model after the
// changes. Each gives the asset classification more effect on the severity
// level than the classification offset gives. The scaled-offset form
// multiplies the seven classification offsets by one factor. The weight form
// removes the classification offset and multiplies the base score by a weight
// of the classification. The range form limits the severity level of a
// finding to a range of its classification. Each form, and the changed model
// after the changes beside it, is fitted to the published panel labels of the
// 135 findings and to the panel labels of arm 3 of Study 5 on the findings
// that have one. The normalizing maximum stays 21.0, and no computation
// changes a constant of the model.

// The scores of the analysis, as indexes. The changed model after the changes
// is the score that each form is compared with.
const (
	study4FormModel = iota
	study4FormScaled
	study4FormWeight
	study4FormRange
)

// study4FormNames names the scores, in the order of their indexes.
var study4FormNames = []string{changedModelNameAmended, "scaled-offset form", "weight form", "range form"}

const (
	// study4MaxPasses is the number of passes after which the search ends.
	study4MaxPasses = 20
	// study4WeightStep is the step between two values of a weight.
	study4WeightStep = 0.25
	// study4WeightCount is the number of values of a weight, 0.25 to 2.00.
	study4WeightCount = 8
	// study4ColOver and study4ColUnder name two columns of the tables.
	study4ColOver  = "Overestimates"
	study4ColUnder = "Underestimates"
)

// study4Factors are the factors of the scaled-offset form, in the order of
// the report. Of two factors with equal figures the fit takes the first, which
// is the factor nearest 1.
var study4Factors = []float64{1, 2, 3, 4, 6, 8}

// study4Params holds, for each classification in the order of
// study4ClassOrder, the index of the value of its parameter. The changed
// model and the scaled-offset form hold one value for every classification.
type study4Params [7]int

// study4Fill returns the parameters with value v for every classification.
func study4Fill(v int) study4Params {
	var p study4Params
	for c := range p {
		p[c] = v
	}
	return p
}

// study4Range is a range of severity levels, as ranks: a lowest level and a
// highest level.
type study4Range struct{ lo, hi int }

// study4FullRange is the range from Minimal to Debilitating. It limits no
// level.
var study4FullRange = study4Range{0, len(rankWord) - 1}

// clamp returns level limited to the range. A level below the lowest level
// takes the lowest level, and a level above the highest level takes the
// highest level.
func (r study4Range) clamp(level int) int { return min(max(level, r.lo), r.hi) }

// String names the range by its lowest and its highest level.
func (r study4Range) String() string { return rankWord[r.lo] + " to " + rankWord[r.hi] }

// study4Weights returns the values of a weight, 0.25 to 2.00 in steps of
// 0.25, in the order of the tie rule of step 3: the weight nearest 1.00 first,
// and of two weights at the same distance the lower first. The first value,
// 1.00, is the start of the search.
func study4Weights() []float64 {
	w := make([]float64, 0, study4WeightCount)
	for k := 1; k <= study4WeightCount; k++ {
		w = append(w, study4WeightStep*float64(k))
	}
	slices.SortStableFunc(w, func(a, b float64) int { return cmp.Compare(math.Abs(a-1), math.Abs(b-1)) })
	return w
}

// study4Ranges returns the ranges of severity levels in the order of the tie
// rule of step 3: the range with the most levels first, and of two ranges with
// the same number of levels the one with the lower lowest level first. The
// first range, Minimal to Debilitating, is the start of the search.
func study4Ranges() []study4Range {
	top := len(rankWord) - 1
	var out []study4Range
	for width := top; width >= 0; width-- {
		for lo := 0; lo+width <= top; lo++ {
			out = append(out, study4Range{lo, lo + width})
		}
	}
	return out
}

// study4ScaledScalar returns the raw scalar of x in the scaled-offset form at
// factor: the classification offset times factor, applied as the model
// applies an offset, in place of the classification offset of the changed
// model after the changes.
func study4ScaledScalar(x *study4Finding, factor float64) float64 {
	terms := slices.Clone(x.terms[study4Changed])
	terms[study4TermClass] = study5RoleOffset(factor*x.class.offset, terms[study4TermBase])
	return x.scalar(study4Changed, terms)
}

// study4WeightScalar returns the raw scalar of x in the weight form at
// weight: the base times weight and no classification offset, with the other
// terms of the changed model after the changes added after it.
func study4WeightScalar(x *study4Finding, weight float64) float64 {
	terms := slices.Clone(x.terms[study4Changed])
	terms[study4TermBase], terms[study4TermClass] = weight*terms[study4TermBase], 0
	return x.scalar(study4Changed, terms)
}

// study4FormDef is one score of the analysis. values are the printed values
// of its parameter in the order of the tie rule of step 3, and global states
// that one value applies to every classification. norm returns the
// normalized score of a finding whose classification takes value v, limit
// returns the range of its severity level, and fit fits the three thresholds
// with no underestimate permitted.
type study4FormDef struct {
	values []string
	global bool
	norm   func(x *study4Finding, v int) float64
	limit  func(v int) study4Range
	fit    func(points []labeledPoint, ranges []study4Range) study5Fit
}

// study4FormDefs returns the scores of the analysis, in the order of their
// indexes. The changed model, the scaled-offset form and the weight form fit
// their thresholds with residualZeroUnder. The range form fits them with
// study4RangeFit, which limits the level of each finding to its range.
func study4FormDefs() []study4FormDef {
	weights, ranges := study4Weights(), study4Ranges()
	full := func(int) study4Range { return study4FullRange }
	changed := func(x *study4Finding, _ int) float64 { return study5Norm(x.changed) }
	zeroUnder := func(points []labeledPoint, _ []study4Range) study5Fit { return residualZeroUnder(points) }
	factorNames, weightNames, rangeNames := make([]string, 0, len(study4Factors)), make([]string, 0, len(weights)), make([]string, 0, len(ranges))
	for _, f := range study4Factors {
		factorNames = append(factorNames, fmt.Sprintf("%g", f))
	}
	for _, w := range weights {
		weightNames = append(weightNames, fmt.Sprintf("%.2f", w))
	}
	for _, r := range ranges {
		rangeNames = append(rangeNames, r.String())
	}
	return []study4FormDef{
		{values: []string{study5NotAvailable}, global: true, norm: changed, limit: full, fit: zeroUnder},
		{values: factorNames, global: true, limit: full, fit: zeroUnder,
			norm: func(x *study4Finding, v int) float64 { return study5Norm(study4ScaledScalar(x, study4Factors[v])) }},
		{values: weightNames, limit: full, fit: zeroUnder,
			norm: func(x *study4Finding, v int) float64 { return study5Norm(study4WeightScalar(x, weights[v])) }},
		{values: rangeNames, norm: changed, limit: func(v int) study4Range { return ranges[v] }, fit: study4RangeFit},
	}
}

// study4FormSet is the findings with a label in one set of labels, as the
// scores read them. class holds the index of the classification of each
// finding in study4ClassOrder, and norms[k][i][v] the normalized score of
// finding i under score k when its classification takes value v.
type study4FormSet struct {
	labels int
	items  []*study4Finding
	class  []int
	norms  [][][]float64
}

// study4NewFormSet returns the findings with a label in the set labels. It
// fails when a finding has a classification that is not one of the seven.
func study4NewFormSet(findings []study4Finding, labels int, defs []study4FormDef) (*study4FormSet, error) {
	s := &study4FormSet{labels: labels, norms: make([][][]float64, len(defs))}
	for i := range findings {
		x := &findings[i]
		if x.labels[labels] == residualNoLabel {
			continue
		}
		c := slices.Index(study4ClassOrder, x.f.Classification)
		if c < 0 {
			return nil, fmt.Errorf("finding %s: the classification %q is not one of the seven", x.f.ID, x.f.Classification)
		}
		s.items, s.class = append(s.items, x), append(s.class, c)
		for k, d := range defs {
			row := make([]float64, len(d.values))
			for v := range row {
				row[v] = d.norm(x, v)
			}
			s.norms[k] = append(s.norms[k], row)
		}
	}
	return s, nil
}

// all returns the index of every finding of s.
func (s *study4FormSet) all() []int {
	idx := make([]int, len(s.items))
	for i := range idx {
		idx[i] = i
	}
	return idx
}

// at returns the findings idx of s as the fit reads them under score k with
// parameters p, and the range of the level of each.
func (s *study4FormSet) at(defs []study4FormDef, k int, p study4Params, idx []int) ([]labeledPoint, []study4Range) {
	points, ranges := make([]labeledPoint, len(idx)), make([]study4Range, len(idx))
	for j, i := range idx {
		v, x := p[s.class[i]], s.items[i]
		points[j] = labeledPoint{id: x.f.ID, title: x.f.Title, norm: s.norms[k][i][v], rank: x.labels[s.labels]}
		ranges[j] = defs[k].limit(v)
	}
	return points, ranges
}

// level returns the severity level of finding i of s under score k with
// parameters p at thresholds t.
func (s *study4FormSet) level(defs []study4FormDef, k int, p study4Params, t triple, i int) int {
	v := p[s.class[i]]
	return defs[k].limit(v).clamp(t.predictRank(s.norms[k][i][v]))
}

// study4FormFit is one score fitted to a set of findings: the parameters and
// the fit of the thresholds. each holds the fit at each value of a score whose
// one value applies to every classification. passes is the number of passes
// of the search, and settled states that it ended because a pass changed no
// parameter.
type study4FormFit struct {
	params  study4Params
	fit     study5Fit
	each    []study5Fit
	passes  int
	settled bool
}

// fitForm fits score k to the findings idx of s. A score whose one value
// applies to every classification is fitted at each value and takes the value
// of the rule of step 3 with no current value. The weight form and the range
// form are fitted by the search, starting from start.
func (s *study4FormSet) fitForm(defs []study4FormDef, k int, idx []int, start study4Params) study4FormFit {
	if !defs[k].global {
		return s.search(defs, k, idx, start)
	}
	each := make([]study5Fit, len(defs[k].values))
	for v := range each {
		each[v] = defs[k].fit(s.at(defs, k, study4Fill(v), idx))
	}
	out := study4FormFit{each: each, fit: study5Fit{loo: math.NaN()}}
	if v := study4Choose(each, -1); v >= 0 {
		out.params, out.fit = study4Fill(v), each[v]
	}
	return out
}

// search fits score k to the findings idx of s by the search of the
// amendment, one classification at a time, from the parameters start. The
// command starts from study4Params{}, the first value of each classification:
// step 1, "The search starts with every weight at 1.00, or with every range
// from Minimal to Debilitating." Positive control 4 starts from a result.
func (s *study4FormSet) search(defs []study4FormDef, k int, idx []int, start study4Params) study4FormFit {
	fitAt := func(p study4Params) study5Fit { return defs[k].fit(s.at(defs, k, p, idx)) }
	p := start
	// Step 4: "The search ends when one pass over the seven classifications
	// changes no parameter, or after 20 passes."
	for pass := 1; pass <= study4MaxPasses; pass++ {
		moved := false
		// Step 2: "The classifications are visited in this order: Boundary
		// Asset, ID, Secrets & Control, Multi-Tenant Federal Data Store,
		// Single-Tenant Federal Data Store, Fed Processing, Non-Fed
		// Processing, Ancillary." The index c follows study4ClassOrder, which
		// names them in that order.
		for c := range p {
			fits := make([]study5Fit, len(defs[k].values))
			for v := range fits {
				q := p
				q[c] = v
				fits[v] = fitAt(q)
			}
			if v := study4Choose(fits, p[c]); v != p[c] {
				p[c], moved = v, true
			}
		}
		if !moved {
			return study4FormFit{params: p, fit: fitAt(p), passes: pass, settled: true}
		}
	}
	return study4FormFit{params: p, fit: fitAt(p), passes: study4MaxPasses}
}

// study4Choose returns the index of the value that step 3 takes from fits,
// the fit under each value in the order of the tie rule, when the parameter
// holds the value current, or -1 for none. It returns current when no value
// meets the zero-underestimate condition.
//
// Step 3: "At each visit, the parameter of that classification takes the
// value that gives the smallest ordinal loss, then the most exact matches,
// with every other parameter held. A value under which no thresholds meet the
// zero-underestimate condition is not taken. Among equal values the current
// value is kept. When the current value is not among them, the weight nearest
// 1.00 is taken, and the lower weight of two at the same distance. For a
// range, the range with the most levels is taken, and the range with the
// lower lowest level of two with the same number."
func study4Choose(fits []study5Fit, current int) int {
	best := -1
	for v, f := range fits {
		if !f.feasible {
			continue
		}
		// A later value replaces the best only when it is strictly better, so
		// best is the first value, in the order of the tie rule, among the
		// equal values.
		if best < 0 || f.loss < fits[best].loss || f.loss == fits[best].loss && f.exact > fits[best].exact {
			best = v
		}
	}
	if best < 0 {
		return current
	}
	if current >= 0 && current < len(fits) {
		if c := fits[current]; c.feasible && c.loss == fits[best].loss && c.exact == fits[best].exact {
			return current
		}
	}
	return best
}

// study4RangeFit fits three thresholds with no underestimate permitted to
// points whose severity level is limited to ranges. It searches the candidate
// cuts of residualFitSearch in the same order and takes the triple with the
// smallest ordinal loss, then the largest sum of the distances from each
// threshold to its nearest score, then the first triple found. The fit is not
// feasible when a range ends below the label of its point. With every range
// from Minimal to Debilitating it returns the triple of residualZeroUnder.
func study4RangeFit(points []labeledPoint, ranges []study4Range) study5Fit {
	if len(points) == 0 || len(ranges) != len(points) {
		return study5Fit{loo: math.NaN()}
	}
	for i, p := range points {
		if ranges[i].hi < p.rank {
			return study5Fit{loo: math.NaN()}
		}
	}
	cuts := candidateCuts(points)
	terms, limits, fixed := study4RangeTerms(points, ranges, cuts)
	norms := make([]float64, len(points))
	for i, p := range points {
		norms[i] = p.norm
	}
	margin := make([]float64, len(cuts))
	for k, c := range cuts {
		margin[k] = nearest(norms, c)
	}
	ordinal, bestMargin, best := math.MaxInt, -1.0, triple{}
	for a := 0; a < limits[0]; a++ {
		for b := a; b < limits[1]; b++ {
			for c := b; c < limits[2]; c++ {
				ord := fixed + terms[0][a] + terms[1][b] + terms[2][c]
				if ord > ordinal {
					continue
				}
				if m := margin[a] + margin[b] + margin[c]; ord < ordinal || m > bestMargin {
					ordinal, bestMargin, best = ord, m, triple{cuts[a], cuts[b], cuts[c]}
				}
			}
		}
	}
	if ordinal == math.MaxInt {
		return study5Fit{loo: math.NaN()}
	}
	return study4RangeAt(points, ranges, best)
}

// study4RangeTerms splits the ordinal loss of a triple of cuts by threshold:
// the loss of the triple whose thresholds sit at the cuts a, b and c is fixed
// + terms[0][a] + terms[1][b] + terms[2][c]. fixed is the loss with every
// point at or above the three thresholds. A point below the threshold at cut
// index k of level j+1 changes the loss by the cost of level j less the cost
// of level j+1, each cost taken after the range limits the level. limits[j]
// is the index of the first cut at which the threshold of level j+1
// underestimates a point: a point labeled j+1 or above whose range reaches
// below its label.
func study4RangeTerms(points []labeledPoint, ranges []study4Range, cuts []float64) (terms [3][]int, limits [3]int, fixed int) {
	for j := range terms {
		terms[j], limits[j] = make([]int, len(cuts)+1), len(cuts)
	}
	for i, p := range points {
		r, rank := ranges[i], p.rank
		cost := func(level int) int { return study4Abs(r.clamp(level) - rank) }
		// first is the index of the first cut above the score: the point is
		// below the cut at every index from first on.
		first := sort.Search(len(cuts), func(k int) bool { return cuts[k] > p.norm })
		fixed += cost(len(rankWord) - 1)
		for j := range terms {
			terms[j][first] += cost(j) - cost(j+1)
			if r.lo < rank && rank > j {
				limits[j] = min(limits[j], first)
			}
		}
	}
	for j := range terms {
		for k := 1; k < len(cuts); k++ {
			terms[j][k] += terms[j][k-1]
		}
	}
	return terms, limits, fixed
}

// study4RangeAt returns the figures of thresholds t on points whose severity
// level is limited to ranges, with no leave-one-out figure.
func study4RangeAt(points []labeledPoint, ranges []study4Range, t triple) study5Fit {
	f := study5Fit{feasible: true, t: t, loo: math.NaN()}
	for i, p := range points {
		switch d := ranges[i].clamp(t.predict(p)) - p.rank; {
		case d == 0:
			f.exact++
		case d > 0:
			f.over++
			f.loss += d
		default:
			f.under++
			f.loss -= d
		}
	}
	return f
}

// study4Abs returns the absolute value of v.
func study4Abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// study4SameFit reports whether two fits have the same thresholds and the
// same four counts.
func study4SameFit(a, b study5Fit) bool {
	return a.feasible == b.feasible && a.t == b.t && a.exact == b.exact && a.over == b.over && a.under == b.under && a.loss == b.loss
}

// looLevel repeats the whole fit of score k, its parameters and its
// thresholds, on the findings of s other than left, and returns the severity
// level of left under that fit. ok is false when that fit has no thresholds.
func (s *study4FormSet) looLevel(defs []study4FormDef, k, left int) (level int, ok bool) {
	idx := make([]int, 0, len(s.items))
	for i := range s.items {
		if i != left {
			idx = append(idx, i)
		}
	}
	f := s.fitForm(defs, k, idx, study4Params{})
	if !f.fit.feasible {
		return 0, false
	}
	return s.level(defs, k, f.params, f.fit.t, left), true
}

// study4FormResult is one score fitted to one set of labels: its fit, the
// leave-one-out counts of exact matches and underestimates, its figures on
// the other set of labels, and its verdict.
type study4FormResult struct {
	form, labels       int
	fit                study4FormFit
	looExact, looUnder int
	cross              study5Fit
	candidate          bool
}

// study4FormsResult holds the scores, the positive controls of the forms, the
// number of findings in each set of labels, and each score fitted to each set
// of labels, by set of labels and then by score. loo states that the
// leave-one-out figures and the verdicts were computed.
type study4FormsResult struct {
	defs     []study4FormDef
	controls []string
	sizes    []int
	results  [][]study4FormResult
	loo      bool
}

// study4Forms fits the changed model after the changes and the three forms to
// each set of labels, computes the positive controls of the forms and the
// figures across the two sets of labels, and, with loo, the leave-one-out
// figures and the verdicts. It fails when a positive control fails or when a
// fit has no thresholds.
func study4Forms(findings []study4Finding, loo bool) (*study4FormsResult, error) {
	defs := study4FormDefs()
	sets := make([]*study4FormSet, len(study4LabelNames))
	res := &study4FormsResult{defs: defs, loo: loo, sizes: make([]int, len(sets)), results: make([][]study4FormResult, len(sets))}
	type job struct{ labels, form int }
	var jobs []job
	for labels := range sets {
		s, err := study4NewFormSet(findings, labels, defs)
		if err != nil {
			return nil, err
		}
		sets[labels], res.sizes[labels] = s, len(s.items)
		res.results[labels] = make([]study4FormResult, len(defs))
		for k := range defs {
			jobs = append(jobs, job{labels, k})
		}
	}
	residualEach(len(jobs), func(j int) {
		s, k := sets[jobs[j].labels], jobs[j].form
		res.results[jobs[j].labels][k] = study4FormResult{form: k, labels: jobs[j].labels, fit: s.fitForm(defs, k, s.all(), study4Params{})}
	})
	if err := res.crossFigures(sets); err != nil {
		return nil, err
	}
	controls, err := study4FormsControls(findings, sets, res)
	if err != nil {
		return nil, err
	}
	res.controls = controls
	if loo {
		if err := res.leaveOneOut(sets); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// crossFigures scores the parameters and thresholds of each fit against the
// labels of the other set. It fails when a fit has no thresholds.
func (res *study4FormsResult) crossFigures(sets []*study4FormSet) error {
	for labels, rs := range res.results {
		other := sets[len(sets)-1-labels]
		for k := range rs {
			r := &rs[k]
			if !r.fit.fit.feasible {
				return fmt.Errorf("the %s on the %s: no thresholds meet the zero-underestimate condition", study4FormNames[k], study4LabelNames[labels])
			}
			points, ranges := other.at(res.defs, k, r.fit.params, other.all())
			r.cross = study4RangeAt(points, ranges, r.fit.fit.t)
		}
	}
	return nil
}

// leaveOneOut computes the leave-one-out counts of each fit and the verdict of
// each form. It fails when a fit with a finding left out has no thresholds.
func (res *study4FormsResult) leaveOneOut(sets []*study4FormSet) error {
	type fold struct{ labels, form, left int }
	var folds []fold
	for labels, s := range sets {
		for k := range res.defs {
			for i := range s.items {
				folds = append(folds, fold{labels, k, i})
			}
		}
	}
	levels, ok := make([]int, len(folds)), make([]bool, len(folds))
	residualEach(len(folds), func(j int) {
		f := folds[j]
		levels[j], ok[j] = sets[f.labels].looLevel(res.defs, f.form, f.left)
	})
	for j, f := range folds {
		x := sets[f.labels].items[f.left]
		if !ok[j] {
			return fmt.Errorf("the %s on the %s without %s: no thresholds meet the zero-underestimate condition", study4FormNames[f.form], study4LabelNames[f.labels], x.f.ID)
		}
		r := &res.results[f.labels][f.form]
		switch label := x.labels[f.labels]; {
		case levels[j] == label:
			r.looExact++
		case levels[j] < label:
			r.looUnder++
		}
	}
	for _, rs := range res.results {
		model := rs[study4FormModel]
		for k := range rs {
			rs[k].candidate = k != study4FormModel && rs[k].looExact >= model.looExact && rs[k].looUnder <= model.looUnder
		}
	}
	return nil
}

// study4FormsControls computes the four positive controls of the forms and
// returns the line that states each. It fails when a control fails.
func study4FormsControls(findings []study4Finding, sets []*study4FormSet, res *study4FormsResult) ([]string, error) {
	var lines []string
	for _, control := range []func() (string, error){
		func() (string, error) { return study4FormsControl1(findings, res) },
		func() (string, error) { return study4FormsControl2(sets, res) },
		func() (string, error) { return study4FormsControl3(findings) },
		func() (string, error) { return study4FormsControl4(sets, res) },
	} {
		line, err := control()
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
	}
	return lines, nil
}

// study4FormsControl1 holds the scaled-offset form at factor 1 equal to the
// changed model after the changes: the score of each finding, and the fit to
// each set of labels.
func study4FormsControl1(findings []study4Finding, res *study4FormsResult) (string, error) {
	var bad []string
	for i := range findings {
		x := &findings[i]
		if math.Abs(study4ScaledScalar(x, 1)-x.changed) > study4Tolerance {
			bad = append(bad, x.f.ID)
		}
	}
	one := slices.Index(study4Factors, 1)
	var fits []string
	for labels, rs := range res.results {
		model, scaled := rs[study4FormModel].fit.fit, rs[study4FormScaled].fit.each
		if one < 0 || one >= len(scaled) || !study4SameFit(scaled[one], model) {
			bad = append(bad, "the fit to the "+study4LabelNames[labels])
			continue
		}
		fits = append(fits, fmt.Sprintf("on the %s %d exact matches, %d overestimates, %d underestimates and an ordinal loss of %d at %s",
			study4LabelNames[labels], model.exact, model.over, model.under, model.loss, residualTriple(model.t)))
	}
	if len(bad) > 0 {
		return "", fmt.Errorf("positive control 1 of the forms: at factor 1 the scaled-offset form differs from the changed model after the changes in %s", strings.Join(bad, ", "))
	}
	return fmt.Sprintf("Positive control 1 of the forms: at factor 1 the scaled-offset form gives the score of the changed model after the "+
		"changes for each of the %d findings, to %.0e, and the fit of that model to each set of labels, %s.",
		len(findings), study4Tolerance, strings.Join(fits, ", and ")), nil
}

// study4FormsControl2 holds the range form with every range from Minimal to
// Debilitating equal to the changed model after the changes: the level of
// each finding at the installed thresholds and at the fitted thresholds, and
// the fit to each set of labels.
func study4FormsControl2(sets []*study4FormSet, res *study4FormsResult) (string, error) {
	var bad []string
	for labels, s := range sets {
		model := res.results[labels][study4FormModel].fit.fit
		if full := study4RangeFit(s.at(res.defs, study4FormRange, study4Params{}, s.all())); !study4SameFit(full, model) {
			bad = append(bad, "the fit to the "+study4LabelNames[labels])
		}
		for i, x := range s.items {
			for _, t := range []triple{changedModelThresholds, model.t} {
				if s.level(res.defs, study4FormRange, study4Params{}, t, i) != t.predictRank(study5Norm(x.changed)) {
					bad = append(bad, x.f.ID+" at "+residualTriple(t))
				}
			}
		}
	}
	if len(bad) > 0 {
		return "", fmt.Errorf("positive control 2 of the forms: with every range from Minimal to Debilitating the range form differs from the changed model after the changes in %s", strings.Join(bad, ", "))
	}
	return fmt.Sprintf("Positive control 2 of the forms: with every range from Minimal to Debilitating, the range form gives the severity "+
		"level of the changed model after the changes for each of the %d findings at %s and at the thresholds of the fit of that model to "+
		"each set of labels, and its fit to each set of labels equals the fit of that model.",
		len(sets[study4Published].items), residualTriple(changedModelThresholds)), nil
}

// study4FormsControl3 holds the weight form with every weight at 1.00 equal
// to the changed model after the changes with its seven classification
// offsets at zero, as the sensitivity analysis sets an offset to zero.
func study4FormsControl3(findings []study4Finding) (string, error) {
	offsets, err := study4Offsets(study4Changed)
	if err != nil {
		return "", err
	}
	var bad []string
	worst := 0.0
	for i := range findings {
		x := &findings[i]
		c := slices.Index(study4ClassOrder, x.f.Classification)
		if c < 0 || c >= len(offsets) {
			bad = append(bad, x.f.ID)
			continue
		}
		terms := slices.Clone(x.terms[study4Changed])
		terms[offsets[c].term] = offsets[c].valueAt(x, study4Changed, 0)
		d := math.Abs(study4WeightScalar(x, 1) - x.scalar(study4Changed, terms))
		worst = max(worst, d)
		if d > study4Tolerance {
			bad = append(bad, x.f.ID)
		}
	}
	if len(bad) > 0 {
		return "", fmt.Errorf("positive control 3 of the forms: with every weight at 1.00 the weight form differs from the changed model after the changes with its classification offsets at zero for %s", changedModelIDs(bad))
	}
	return fmt.Sprintf("Positive control 3 of the forms: with every weight at 1.00, the weight form gives the score of the changed model "+
		"after the changes with its seven classification offsets at zero for each of the %d findings, to %.0e. The largest difference is %.1e.",
		len(findings), study4Tolerance, worst), nil
}

// study4FormsControl4 holds the search of the weight form and of the range
// form at its end: a second run from each result changes no parameter.
func study4FormsControl4(sets []*study4FormSet, res *study4FormsResult) (string, error) {
	var ends []string
	for _, k := range []int{study4FormWeight, study4FormRange} {
		for labels, s := range sets {
			first := res.results[labels][k].fit
			again := s.search(res.defs, k, s.all(), first.params)
			if !again.settled || again.passes != 1 || again.params != first.params {
				return "", fmt.Errorf("positive control 4 of the forms: a second run of the search of the %s on the %s from its result took %d passes and moved from %v to %v",
					study4FormNames[k], study4LabelNames[labels], again.passes, first.params, again.params)
			}
			end := "after 20 passes"
			if first.settled {
				end = "when a pass changed no parameter"
			}
			ends = append(ends, fmt.Sprintf("the %s on the %s after %s, %s", study4FormNames[k], study4LabelNames[labels], study4Passes(first.passes), end))
		}
	}
	return "Positive control 4 of the forms: the search ends, " + strings.Join(ends, "; ") +
		", and a second run from each result changes no parameter.", nil
}

// study4Passes names a number of passes of the search.
func study4Passes(n int) string {
	if n == 1 {
		return "1 pass"
	}
	return fmt.Sprintf("%d passes", n)
}

// paramValues returns the printed value of the parameter of each
// classification of r, in the order of study4ClassOrder.
func (res *study4FormsResult) paramValues(r study4FormResult) []string {
	values := res.defs[r.form].values
	out := make([]string, 0, len(r.fit.params))
	for _, v := range r.fit.params {
		out = append(out, values[v])
	}
	return out
}

// printStudy4Forms prints the three classification-first forms beside the
// changed model after the changes on each set of labels, the parameters of
// the weight form and the range form, and the figures across the two sets of
// labels.
func printStudy4Forms(res *study4FormsResult) {
	fmt.Print("\n## Analysis 3. Three Classification-First Forms of the Score\n\n")
	fmt.Println("Each form is computed for the changed model after the changes. The scaled-offset form multiplies the seven " +
		"classification offsets by one factor, applied as the model applies an offset. The weight form removes the classification " +
		"offset and multiplies the base score by a weight of the classification before the other terms are added. The range form " +
		"limits the severity level of a finding to a range of its classification. At each value of the parameters the thresholds are " +
		"fitted with no underestimate permitted, and the chosen value gives the smallest ordinal loss, then the most exact matches. " +
		"The weight form and the range form are fitted by the search of the amendment, one classification at a time. The " +
		"leave-one-out figures repeat the whole fit, parameters and thresholds, with each finding left out. A form is a candidate on " +
		"a set of labels when its leave-one-out exact matches are at least those of the changed model after the changes and its " +
		"leave-one-out underestimates are no more than those of that model. The normalizing maximum stays 21.0.")
	for _, line := range res.controls {
		fmt.Printf("\n%s\n", line)
	}
	for labels, rs := range res.results {
		fmt.Printf("\n### Classification-First Forms, %s\n\n%d findings.\n\n", study4LabelNames[labels], res.sizes[labels])
		residualHeader("Score", "Parameters", residualColThresholds, residualColExact, study4ColOver, study4ColUnder, residualColLoss,
			"Leave-one-out exact", "Leave-one-out underestimated", "Verdict")
		for _, r := range rs {
			residualRow(res.formCells(r)...)
		}
		fmt.Print("\nThe scaled-offset form at each factor:\n\n")
		residualHeader("Factor", residualColThresholds, residualColExact, study4ColOver, study4ColUnder, residualColLoss, "Chosen")
		for _, r := range rs {
			if r.form != study4FormScaled {
				continue
			}
			for v, f := range r.fit.each {
				residualRow(res.defs[r.form].values[v], residualTriple(f.t), fmt.Sprint(f.exact), fmt.Sprint(f.over), fmt.Sprint(f.under),
					fmt.Sprint(f.loss), residualYes(v == r.fit.params[0]))
			}
		}
	}
	printStudy4FormParams(res)
	printStudy4FormCross(res)
}

// formCells returns the cells of the row of r in the table of its set of
// labels.
func (res *study4FormsResult) formCells(r study4FormResult) []string {
	f := r.fit.fit
	params := study5NoLabel
	switch r.form {
	case study4FormScaled:
		params = "factor " + res.paramValues(r)[0]
	case study4FormWeight, study4FormRange:
		params = "in the table of parameters"
	}
	looExact, looUnder, verdict := study5NotAvailable, study5NotAvailable, study5NotAvailable
	if res.loo {
		looExact, looUnder = fmt.Sprint(r.looExact), fmt.Sprint(r.looUnder)
		if r.form != study4FormModel {
			verdict = study5IsNotCandidate
			if r.candidate {
				verdict = study5IsCandidate
			}
		}
	}
	return []string{study4FormNames[r.form], params, residualTriple(f.t), fmt.Sprint(f.exact), fmt.Sprint(f.over), fmt.Sprint(f.under),
		fmt.Sprint(f.loss), looExact, looUnder, verdict}
}

// printStudy4FormParams prints the parameters of the weight form and the range
// form fitted to each set of labels, and the passes of each search.
func printStudy4FormParams(res *study4FormsResult) {
	fmt.Print("\n### Parameters of the Weight Form and the Range Form\n\n")
	fmt.Print("The search starts with every weight at 1.00 and every range from Minimal to Debilitating, and visits the " +
		"classifications in the order of the rows.\n\n")
	forms := []int{study4FormWeight, study4FormRange}
	cols := []string{"Classification"}
	for _, k := range forms {
		for labels := range res.results {
			cols = append(cols, study4Title(study4FormNames[k])+", "+study4LabelNames[labels])
		}
	}
	residualHeader(cols...)
	for c, name := range study4ClassOrder {
		cells := []string{name}
		for _, k := range forms {
			for _, rs := range res.results {
				cells = append(cells, res.paramValues(rs[k])[c])
			}
		}
		residualRow(cells...)
	}
	cells := []string{"Passes of the search"}
	for _, k := range forms {
		for _, rs := range res.results {
			f := rs[k].fit
			end := "20 passes"
			if f.settled {
				end = "a pass changed no parameter"
			}
			cells = append(cells, fmt.Sprintf("%d, %s", f.passes, end))
		}
	}
	residualRow(cells...)
}

// printStudy4FormCross prints the figures of the parameters and thresholds
// fitted to each set of labels against the labels of the other set.
func printStudy4FormCross(res *study4FormsResult) {
	fmt.Print("\n### Figures Across the Two Sets of Labels\n\n")
	fmt.Print("The parameters and thresholds fitted to one set of labels are scored against the labels of the other set.\n\n")
	residualHeader("Score", "Fitted to", "Scored against", residualColFindings, residualColExact, study4ColOver, study4ColUnder, residualColLoss)
	for labels, rs := range res.results {
		other := len(res.results) - 1 - labels
		for _, r := range rs {
			c := r.cross
			residualRow(study4FormNames[r.form], study4LabelNames[labels], study4LabelNames[other], fmt.Sprint(res.sizes[other]),
				fmt.Sprint(c.exact), fmt.Sprint(c.over), fmt.Sprint(c.under), fmt.Sprint(c.loss))
		}
	}
}
