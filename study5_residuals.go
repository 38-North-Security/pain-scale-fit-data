package main

import (
	"fmt"
	"math"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
)

// The residual study finds the findings that cause the fit of the changed
// model after the changes to the panel labels of arm 3 of Study 5. The
// population is the findings with a panel label in arm 3, and the score is
// the normalized score of the changed model after the changes. The study
// classifies the population at three threshold sets, lists the findings that
// bound each threshold of the zero-underestimate fit, fits the thresholds
// again with findings left out, and computes two tests of cause for each
// finding. The label test holds when the panel does not hold the label of the
// finding firmly. The base test holds when score D, which takes the Impact
// sub score as its base, classifies the finding exactly and the model does
// not.

// The three threshold sets of the study, in the order of the report.
const (
	residualSetZeroUnder = iota
	residualSetFree
	residualSetInstalled
)

// residualSetNames names the threshold sets, in the order of their indexes.
var residualSetNames = []string{"zero-underestimate fit", "fit with underestimates permitted", "installed thresholds"}

const (
	// residualGreedySteps is the number of steps of the greedy removal that
	// the command computes.
	residualGreedySteps = 20
	// residualLowest is the number of findings listed for each threshold.
	residualLowest = 8
	// residualStudiedLowest is the number of findings at the head of each
	// list of residualLowest that join the studied findings.
	residualStudiedLowest = 3
	// residualFar is the distance in severity levels from which a mismatch
	// is listed by id.
	residualFar = 2
	// residualArm is the arm of the panel whose labels the study fits.
	residualArm = 3
	// residualArmAgain is the arm whose panel label the label test compares
	// with the panel label of arm 3.
	residualArmAgain = 4
	// residualNoLabel is the rank of a finding with no panel label.
	residualNoLabel = -1
	// residualTolerance is the largest difference between two sums of the
	// same terms that is read as equal.
	residualTolerance = 1e-9
)

// The sources of the base of a finding in the changed model after the
// changes.
const (
	residualSourceStored   = "CVSS base score"
	residualSourceVector   = "base score of the vector"
	residualSourceAssumed  = "assumed vector"
	residualSourceCritical = "critical assumed vector"
)

// The column names that more than two tables of the report use.
const (
	residualColFinding    = "Finding"
	residualColFindings   = "Findings"
	residualColExact      = "Exact"
	residualColLoss       = "Ordinal loss"
	residualColThresholds = "Thresholds"
	residualColLabel      = "Panel label"
	residualColScore      = "Normalized score"
)

// residualTerms is the raw scalar of one finding in the changed model after
// the changes, split into its base and the terms that the model adds to it.
// source states where the base comes from, and vector is the vector that the
// finding is scored from.
type residualTerms struct {
	source, vector                                  string
	base, class, proximate, crossTenant, publicData float64
}

// residualFinding is one finding of the population with every figure that the
// study prints for it. point holds its normalized score in the changed model
// after the changes and its panel label of arm 3, and pointD holds its score
// D with the same label. arms holds its panel label in each arm by the number
// of the arm, residualNoLabel for no panel label, and personas holds the
// level that each persona of arm 3 gave, in the order of study5RaterNames.
// split records that a persona of arm 3 did not give the same level in its
// replies.
type residualFinding struct {
	row                       study5Row
	terms                     residualTerms
	point, pointD             labeledPoint
	arms                      map[int]int
	personas                  [study5Raters]int
	split                     bool
	personasDiffer, armDiffer bool
	labelTest, baseTest       bool
}

// residualSet is the classification of the population at one threshold set.
// table counts the findings by panel label (rows) and predicted severity
// level (columns). overFar and underFar are the ids of the findings that the
// set overestimates and underestimates by residualFar levels or more.
type residualSet struct {
	name              string
	fit               study5Fit
	table             [4][4]int
	overFar, underFar []string
}

// residualStep is one step of the greedy removal: the id it removed and the
// zero-underestimate fit on the n findings that remain.
type residualStep struct {
	removed string
	n       int
	fit     study5Fit
}

// residualSizes counts the n findings of one group by the two tests of cause.
type residualSizes struct {
	name                                  string
	n, labelOnly, baseOnly, both, neither int
}

// residualResult holds every figure of the study. findings are the
// population in the order of the labeled sets. labels counts their panel
// labels by severity level. sets are the threshold sets by index. lowest
// holds, for the threshold of each level above minimal, the findings that
// bound it. under are the findings that the fit with underestimates permitted
// underestimates. without is the zero-underestimate fit on the withoutN
// findings that remain when under is left out. steps are the steps of the
// greedy removal. studied are the studied findings in the order of findings.
// freeD is the fit of score D with underestimates permitted. sizes count the
// groups of the population by the tests of cause. noLevel is the number of
// replies of arm 3 with no level after all their attempts. classes counts the
// panel labels of the population by asset classification, in the order of
// study4ClassOrder, and by severity level.
type residualResult struct {
	findings []residualFinding
	labels   [4]int
	classes  [][4]int
	sets     []residualSet
	lowest   [][]residualFinding
	under    []residualFinding
	without  study5Fit
	withoutN int
	steps    []residualStep
	studied  []residualFinding
	freeD    study5Fit
	sizes    []residualSizes
	noLevel  int
}

// cmdStudy5Residuals prints the residual study. It computes every figure
// before it prints any, so a failed input prints nothing.
func cmdStudy5Residuals(args []string) error {
	res, err := study5Residuals(outDir(args), residualGreedySteps, true)
	if err != nil {
		return err
	}
	printStudy5Residuals(res)
	return nil
}

// study5Residuals reads the inputs of the study5 command from dir and
// computes every figure of the residual study, with steps steps of the greedy
// removal. With loo false, the fit with the underestimated findings left out
// carries no leave-one-out figure. It fails when an input fails, when a
// finding of the population has no facts, when the split of a score into its
// terms does not give the score, and when a zero-underestimate fit has no
// thresholds.
func study5Residuals(dir string, steps int, loo bool) (*residualResult, error) {
	d, err := loadStudy5Data(dir)
	if err != nil {
		return nil, err
	}
	findings, err := residualFindings(dir, d)
	if err != nil {
		return nil, err
	}
	points := make([]labeledPoint, len(findings))
	pointsD := make([]labeledPoint, len(findings))
	for i, f := range findings {
		points[i], pointsD[i] = f.point, f.pointD
	}
	zero := residualZeroUnder(points)
	if !zero.feasible {
		return nil, fmt.Errorf("the zero-underestimate fit of the %d findings: no thresholds meet the condition", len(points))
	}
	res := &residualResult{findings: findings, freeD: residualFree(pointsD)}
	for i, fit := range []study5Fit{zero, residualFree(points), study5At(points, changedModelThresholds)} {
		res.sets = append(res.sets, residualSetAt(residualSetNames[i], points, fit))
	}
	residualTests(res.findings, res.sets[residualSetFree].fit.t, res.freeD.t)
	free := res.sets[residualSetFree].fit.t
	res.classes = make([][4]int, len(study4ClassOrder))
	for _, f := range res.findings {
		res.labels[f.point.rank]++
		if free.predict(f.point) < f.point.rank {
			res.under = append(res.under, f)
		}
		c := slices.Index(study4ClassOrder, f.row.finding.Classification)
		if c < 0 {
			return nil, fmt.Errorf("finding %s: the classification %q is not one of the seven", f.point.id, f.row.finding.Classification)
		}
		res.classes[c][f.point.rank]++
	}
	for level := 1; level < len(rankWord); level++ {
		res.lowest = append(res.lowest, residualLowestAt(res.findings, level))
	}
	if err := res.removals(points, steps, loo); err != nil {
		return nil, err
	}
	res.studied = residualStudied(res)
	res.sizes = residualSizesOf(res)
	_, res.noLevel = study5InvalidCounts(d.journal, residualArm)
	return res, nil
}

// residualFindings returns the findings of d with a panel label in arm 3,
// each scored in the changed model after the changes and in score D, with
// its panel labels in each arm and the levels of the personas of arm 3.
func residualFindings(dir string, d *study5Data) ([]residualFinding, error) {
	facts, err := study5ReadSets(dir, func(f changedModelFacts) string { return f.ID }, func(*changedModelFacts, string) {})
	if err != nil {
		return nil, err
	}
	byID := make(map[string]changedModelFacts, len(facts))
	for _, f := range facts {
		byID[f.ID] = f
	}
	personas, err := readStudy5Ranks(dir, study5RatingsFile, d.ids)
	if err != nil {
		return nil, err
	}
	var out []residualFinding
	for _, r := range d.rows {
		if r.label.rank < 0 {
			continue
		}
		x, ok := byID[r.finding.ID]
		if !ok {
			return nil, fmt.Errorf("finding %s has no facts in its labeled set", r.finding.ID)
		}
		v, err := changedModelAmendedScalar(r.finding, x)
		if err != nil {
			return nil, err
		}
		terms, err := residualTermsOf(r.finding, x, v)
		if err != nil {
			return nil, err
		}
		f := residualFinding{
			row: r, terms: terms,
			point:  labeledPoint{id: r.finding.ID, title: r.finding.Title, norm: study5Norm(v), rank: r.label.rank},
			pointD: study5Point(r, study5ScoreD),
		}
		f.readPanel(d, personas)
		out = append(out, f)
	}
	return out, nil
}

// readPanel records the panel label of the finding in each arm, the level
// that each persona of arm 3 gave it, and whether a persona of arm 3 did not
// give the same level in all its replies. A reply with no level counts as a
// reply that differs, as study5Unanimous counts it.
func (f *residualFinding) readPanel(d *study5Data, personas map[string]map[string]int) {
	id := f.row.finding.ID
	f.arms = make(map[int]int, len(study5Arms))
	for _, arm := range study5Arms {
		f.arms[arm.n] = residualNoLabel
		if l, ok := d.arms[arm.n][id]; ok {
			f.arms[arm.n] = l.rank
		}
	}
	for i, p := range study5RaterNames {
		f.personas[i] = personas[p][id]
		if !study5Unanimous(d.journal, residualArm, p, id) {
			f.split = true
		}
	}
}

// residualTermsOf splits v, the raw scalar of a finding in the changed model
// after the changes, into its base and its terms. The base and the vector
// follow changedModelAmendedScalar, and each term is the amount that the
// function of the model that adds it adds. The public-data-exposure term is
// what remains of v after the base and the other terms. The function fails
// unless that remainder is zero or changedModelPublicDataTerm, so a split
// that does not give v is refused.
func residualTermsOf(f study5Finding, facts changedModelFacts, v float64) (residualTerms, error) {
	class, ok := study5Classes[f.Classification]
	if !ok {
		return residualTerms{}, fmt.Errorf("finding %s: unknown classification %q", f.ID, f.Classification)
	}
	t := residualTerms{source: residualSourceStored, vector: study5ScoredVector(f), base: f.CVSSBase}
	switch {
	case changedModelAssumesCritical(f, facts, class):
		t.source, t.vector = residualSourceCritical, study5AssumedCritical
	case changedModelTakesAssumed(f):
		t.source = residualSourceAssumed
	case f.CVSSBase <= 0:
		t.source = residualSourceVector
	}
	if t.base <= 0 {
		m, err := study5ParseVector(t.vector)
		if err != nil {
			return residualTerms{}, fmt.Errorf("finding %s: scored vector: %w", f.ID, err)
		}
		t.base = study5BaseScore(m)
	}
	t.class = study5RoleOffset(class.offset, t.base)
	t.proximate = study5AddProximate(0, f)
	before := t.base + t.class + t.proximate
	t.crossTenant = study5AddCrossTenant(before, f, class) - before
	rest := v - before - t.crossTenant
	switch {
	case math.Abs(rest) < residualTolerance:
		t.publicData = 0
	case math.Abs(rest-changedModelPublicDataTerm) < residualTolerance:
		t.publicData = changedModelPublicDataTerm
	default:
		return residualTerms{}, fmt.Errorf("finding %s: the base and the terms leave %.6f of the score %.6f, which is not a public-data-exposure term", f.ID, rest, v)
	}
	return t, nil
}

// residualZeroUnder fits the thresholds with no underestimate permitted and
// returns the figures of the fit, with no leave-one-out figure. The fit is
// not feasible when no thresholds meet the condition.
func residualZeroUnder(points []labeledPoint) study5Fit {
	if len(points) == 0 {
		return study5Fit{loo: math.NaN()}
	}
	t, ordinal := residualFitConstrained(points)
	if ordinal == math.MaxInt {
		return study5Fit{loo: math.NaN()}
	}
	return study5At(points, t)
}

// residualFitConstrained returns the triple and the ordinal loss that
// fitBestConstrained returns for points.
func residualFitConstrained(points []labeledPoint) (triple, int) {
	return residualFitSearch(points, true)
}

// residualFitFree returns the triple and the ordinal loss that fitBest
// returns for points.
func residualFitFree(points []labeledPoint) (triple, int) {
	return residualFitSearch(points, false)
}

// residualFitSearch returns the triple and the ordinal loss of fitBest, or of
// fitBestConstrained when zeroUnder is true. It searches the same candidate
// cuts in the same order, under the same tie rule, with the same sum of
// margins. It counts the points of each label below each cut once, so that
// the underestimates and the ordinal loss of a triple take a fixed number of
// steps instead of one pass over the points. A set with a limited point is
// fitted by fitBest or fitBestConstrained, because the limit moves a
// prediction across the bands that the counts describe.
func residualFitSearch(points []labeledPoint, zeroUnder bool) (best triple, ordinal int) {
	if slices.ContainsFunc(points, func(p labeledPoint) bool { return p.limited }) {
		if !zeroUnder {
			return fitBest(points)
		}
		t, ord, _ := fitBestConstrained(points)
		return t, ord
	}
	cuts := candidateCuts(points)
	below, margin := residualCounts(points, cuts)
	ordinal = math.MaxInt
	bestMargin := -1.0
	limitA, limitB, limitC := len(cuts), len(cuts), len(cuts)
	if zeroUnder {
		limitA, limitB, limitC = residualCutLimit(below[:len(cuts)], 1), residualCutLimit(below[:len(cuts)], 2), residualCutLimit(below[:len(cuts)], 3)
	}
	for a := 0; a < limitA; a++ {
		for b := a; b < limitB; b++ {
			for c := b; c < limitC; c++ {
				ord, ok := residualBandLoss(below[a], below[b], below[c], below[len(cuts)], zeroUnder)
				if !ok || ord > ordinal {
					continue
				}
				if m := margin[a] + margin[b] + margin[c]; ord < ordinal || m > bestMargin {
					ordinal, bestMargin, best = ord, m, triple{cuts[a], cuts[b], cuts[c]}
				}
			}
		}
	}
	return best, ordinal
}

// residualCounts returns, for each cut k, the counts below[k][r] of the
// points labeled r whose normalized score is below cuts[k], and the distance
// margin[k] from the cut to the nearest score. below[len(cuts)][r] counts
// every point labeled r.
func residualCounts(points []labeledPoint, cuts []float64) (below [][4]int, margin []float64) {
	norms := make([]float64, len(points))
	for i, p := range points {
		norms[i] = p.norm
	}
	below = make([][4]int, len(cuts)+1)
	margin = make([]float64, len(cuts))
	for k, c := range cuts {
		for _, p := range points {
			if p.norm < c {
				below[k][p.rank]++
			}
		}
		margin[k] = nearest(norms, c)
	}
	for _, p := range points {
		below[len(cuts)][p.rank]++
	}
	return below, margin
}

// residualCutLimit returns the index of the first cut that has a point
// labeled level or above below it, or the number of cuts when none has. A
// threshold of level at that cut or at a later one underestimates that point,
// because the counts below the cuts do not fall as the cuts rise, so the
// zero-underestimate search stops there and skips only triples that it would
// refuse.
func residualCutLimit(below [][4]int, level int) int {
	for k, counts := range below {
		for r := level; r < len(counts); r++ {
			if counts[r] > 0 {
				return k
			}
		}
	}
	return len(below)
}

// residualBandLoss returns the ordinal loss of the triple whose cuts have
// the counts a, b and c below them, among points whose counts by label are
// all. With zeroUnder, ok is false when the triple underestimates a point. A
// point below the cut of a is predicted minimal, below b narrow, below c
// disruptive, and at or above c debilitating. Each label is read at a
// constant index, so no read is indexed by a loop variable.
func residualBandLoss(a, b, c, all [4]int, zeroUnder bool) (ordinal int, ok bool) {
	rows := [4][4]int{
		residualBands(a[0], b[0], c[0], all[0]),
		residualBands(a[1], b[1], c[1], all[1]),
		residualBands(a[2], b[2], c[2], all[2]),
		residualBands(a[3], b[3], c[3], all[3]),
	}
	for r, bands := range rows {
		for band, n := range bands {
			switch {
			case n == 0:
			case band < r && zeroUnder:
				return 0, false
			case band < r:
				ordinal += n * (r - band)
			default:
				ordinal += n * (band - r)
			}
		}
	}
	return ordinal, true
}

// residualBands returns the counts of the points of one label in the four
// predicted levels, from the counts a, b and c of that label below the three
// cuts and its count all.
func residualBands(a, b, c, all int) [4]int {
	return [4]int{a, b - a, c - b, all - c}
}

// residualFree fits the thresholds with underestimates permitted and returns
// the figures of the fit, with no leave-one-out figure.
func residualFree(points []labeledPoint) study5Fit {
	t, _ := residualFitFree(points)
	return study5At(points, t)
}

// residualSetAt classifies the points at the thresholds of fit.
func residualSetAt(name string, points []labeledPoint, fit study5Fit) residualSet {
	s := residualSet{name: name, fit: fit}
	for _, p := range points {
		pred := fit.t.predict(p)
		s.table[p.rank][pred]++
		switch {
		case pred-p.rank >= residualFar:
			s.overFar = append(s.overFar, p.id)
		case p.rank-pred >= residualFar:
			s.underFar = append(s.underFar, p.id)
		}
	}
	return s
}

// residualTests sets the two tests of cause on each finding. free is the fit
// of the model with underestimates permitted, and freeD is the fit of score D
// with underestimates permitted on the same findings. The label test holds
// when the four personas of arm 3 gave different levels, when the panel label
// of arm 4 differs from that of arm 3 or is absent, or when a persona of arm
// 3 did not give the same level in all its replies. The base test holds when
// the model at free does not classify the finding at its panel label and
// score D at freeD does.
func residualTests(findings []residualFinding, free, freeD triple) {
	for i := range findings {
		f := &findings[i]
		f.personasDiffer = slices.Min(f.personas[:]) != slices.Max(f.personas[:])
		again := f.arms[residualArmAgain]
		f.armDiffer = again == residualNoLabel || again != f.arms[residualArm]
		f.labelTest = f.personasDiffer || f.armDiffer || f.split
		f.baseTest = free.predict(f.point) != f.point.rank && freeD.predict(f.pointD) == f.pointD.rank
	}
}

// residualLowestAt returns the residualLowest findings labeled at or above
// level with the lowest normalized scores, in ascending order of the score
// and then of the id. Under the zero-underestimate condition the threshold of
// level does not exceed the first of them.
func residualLowestAt(findings []residualFinding, level int) []residualFinding {
	var out []residualFinding
	for _, f := range findings {
		if f.point.rank >= level {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].point.norm != out[j].point.norm {
			return out[i].point.norm < out[j].point.norm
		}
		return out[i].point.id < out[j].point.id
	})
	return out[:min(residualLowest, len(out))]
}

// removals computes the fit without the underestimated findings and the
// first steps steps of the greedy removal from points.
func (res *residualResult) removals(points []labeledPoint, steps int, loo bool) error {
	under := make(map[string]bool, len(res.under))
	for _, f := range res.under {
		under[f.point.id] = true
	}
	var kept []labeledPoint
	for _, p := range points {
		if !under[p.id] {
			kept = append(kept, p)
		}
	}
	res.without, res.withoutN = residualZeroUnder(kept), len(kept)
	if !res.without.feasible {
		return fmt.Errorf("the zero-underestimate fit without the %d underestimated findings: no thresholds meet the condition", len(res.under))
	}
	if loo {
		res.without.loo = loocvConstrained(kept)
	}
	remain := slices.Clone(points)
	for s := 1; s <= steps && len(remain) > 1; s++ {
		i, fit, ok := residualGreedyStep(remain)
		if !ok {
			return fmt.Errorf("greedy step %d: no removal leaves findings with a zero-underestimate fit", s)
		}
		id := remain[i].id
		remain = slices.Delete(remain, i, i+1)
		res.steps = append(res.steps, residualStep{removed: id, n: len(remain), fit: fit})
	}
	return nil
}

// residualGreedyStep returns the index of the point whose removal gives the
// most exact matches of the zero-underestimate fit on the points that remain,
// and that fit. A tie takes the lower ordinal loss, then the id that sorts
// first in byte order. ok is false when no removal leaves points with such a
// fit. The fit reads the normalized score, the label and the limit of each
// point and not its id or its position, so two points that agree on all three
// leave the same fit when removed. The step fits once for each such group.
func residualGreedyStep(points []labeledPoint) (best int, fit study5Fit, ok bool) {
	type key struct {
		norm    float64
		rank    int
		limited bool
	}
	group := make(map[key]int, len(points))
	var firsts []int
	for i, p := range points {
		k := key{p.norm, p.rank, p.limited}
		if _, seen := group[k]; !seen {
			group[k] = len(firsts)
			firsts = append(firsts, i)
		}
	}
	groupFits := make([]study5Fit, len(firsts))
	residualEach(len(firsts), func(j int) {
		groupFits[j] = residualZeroUnder(residualWithout(points, firsts[j]))
	})
	fits := make([]study5Fit, len(points))
	for i, p := range points {
		fits[i] = groupFits[group[key{p.norm, p.rank, p.limited}]]
	}
	best = -1
	for i, f := range fits {
		if !f.feasible {
			continue
		}
		if best < 0 || residualBetter(f, points[i].id, fits[best], points[best].id) {
			best = i
		}
	}
	if best < 0 {
		return 0, study5Fit{}, false
	}
	return best, fits[best], true
}

// residualBetter reports whether the removal of id with the fit f ranks
// before the removal of other with the fit g: more exact matches, then the
// lower ordinal loss, then the id that sorts first.
func residualBetter(f study5Fit, id string, g study5Fit, other string) bool {
	switch {
	case f.exact != g.exact:
		return f.exact > g.exact
	case f.loss != g.loss:
		return f.loss < g.loss
	default:
		return id < other
	}
}

// residualWithout returns a new slice of the points without the point at i.
func residualWithout(points []labeledPoint, i int) []labeledPoint {
	out := make([]labeledPoint, 0, len(points)-1)
	out = append(out, points[:i]...)
	return append(out, points[i+1:]...)
}

// residualEach calls f(i) for each i in [0, n) on at most GOMAXPROCS
// goroutines. residualEach owns the goroutines: each one stops when the
// channel of indexes is closed and drained, and residualEach returns after
// all of them have stopped. Each call of f writes only to the index i of a
// slice that the caller owns, so the calls share no state that one of them
// writes.
func residualEach(n int, f func(i int)) {
	work := make(chan int)
	var wg sync.WaitGroup
	// A named worker, not a closure called in place: the public export guard
	// refuses an empty parenthesis after a closing brace.
	worker := func() {
		defer wg.Done()
		for i := range work {
			f(i)
		}
	}
	for w := 0; w < min(runtime.GOMAXPROCS(0), n); w++ {
		wg.Add(1)
		go worker()
	}
	for i := 0; i < n; i++ {
		work <- i
	}
	close(work)
	wg.Wait()
}

// residualStudied returns the studied findings in the order of the
// population: the first residualStudiedLowest findings of each list of the
// lowest, every finding that the fit with underestimates permitted
// underestimates, every finding that the greedy removal removed, and every
// finding overestimated by residualFar levels or more at the
// zero-underestimate fit or at the installed thresholds.
func residualStudied(res *residualResult) []residualFinding {
	want := map[string]bool{}
	for _, list := range res.lowest {
		for _, f := range list[:min(residualStudiedLowest, len(list))] {
			want[f.point.id] = true
		}
	}
	for _, f := range res.under {
		want[f.point.id] = true
	}
	for _, s := range res.steps {
		want[s.removed] = true
	}
	for _, i := range []int{residualSetZeroUnder, residualSetInstalled} {
		for _, id := range res.sets[i].overFar {
			want[id] = true
		}
	}
	var out []residualFinding
	for _, f := range res.findings {
		if want[f.point.id] {
			out = append(out, f)
		}
	}
	return out
}

// residualSizesOf counts the overestimates and the exact matches of the
// zero-underestimate fit, and the mismatches at the installed thresholds, by
// the two tests of cause.
func residualSizesOf(res *residualResult) []residualSizes {
	zero, installed := res.sets[residualSetZeroUnder].fit.t, res.sets[residualSetInstalled].fit.t
	groups := []struct {
		name string
		in   func(p labeledPoint) bool
	}{
		{"overestimates at the zero-underestimate fit", func(p labeledPoint) bool { return zero.predict(p) > p.rank }},
		{"exact matches at the zero-underestimate fit", func(p labeledPoint) bool { return zero.predict(p) == p.rank }},
		{"mismatches at the installed thresholds", func(p labeledPoint) bool { return installed.predict(p) != p.rank }},
	}
	out := make([]residualSizes, 0, len(groups))
	for _, g := range groups {
		s := residualSizes{name: g.name}
		for _, f := range res.findings {
			if !g.in(f.point) {
				continue
			}
			s.n++
			switch {
			case f.labelTest && f.baseTest:
				s.both++
			case f.labelTest:
				s.labelOnly++
			case f.baseTest:
				s.baseOnly++
			default:
				s.neither++
			}
		}
		out = append(out, s)
	}
	return out
}

// printStudy5Residuals prints every figure of the residual study as Markdown
// tables.
func printStudy5Residuals(res *residualResult) {
	fmt.Println("## Residual Study of the Fit to the Panel Labels of Arm 3")
	fmt.Printf("\nThe population is the %d findings with a panel label in arm 3 of Study 5. "+
		"The score is the normalized score of the changed model after the changes.\n", len(res.findings))
	printResidualLabels(res)
	printResidualSets(res)
	printResidualLowest(res)
	printResidualUnder(res)
	printResidualRemovals(res)
	printResidualStudied(res)
	printResidualTests(res)
	printResidualSizes(res)
	printResidualClasses(res)
}

// residualMostCommon returns the severity levels with the largest count in
// counts, in the order of severity, and that count. It returns no level when
// every count is zero.
func residualMostCommon(counts [4]int) (levels []int, n int) {
	for r, c := range counts {
		switch {
		case c > n:
			levels, n = []int{r}, c
		case c == n && c > 0:
			levels = append(levels, r)
		}
	}
	return levels, n
}

// printResidualClasses prints the panel labels of the population by asset
// classification, the most common label of each classification and its
// count, and the sum of those counts.
func printResidualClasses(res *residualResult) {
	fmt.Print("\n### R9. Panel Labels of Arm 3 by Asset Classification\n\n")
	fmt.Print("The most common label of a classification names each severity level with the largest count, in the order of " +
		"severity. The last row sums the counts of the most common labels.\n\n")
	residualHeader(append(append([]string{"Classification"}, rankWord...), residualColFindings, "Most common label", "Count of the most common label")...)
	var totals [4]int
	findings, sum := 0, 0
	for c, name := range study4ClassOrder {
		counts := res.classes[c]
		levels, n := residualMostCommon(counts)
		words := []string{}
		for _, l := range levels {
			words = append(words, rankWord[l])
		}
		cells := []string{name}
		all := 0
		for r, k := range counts {
			cells = append(cells, fmt.Sprint(k))
			totals[r] += k
			all += k
		}
		most := study5NoLabel
		if len(words) > 0 {
			most = strings.Join(words, " and ")
		}
		residualRow(append(cells, fmt.Sprint(all), most, fmt.Sprint(n))...)
		findings, sum = findings+all, sum+n
	}
	cells := []string{"total"}
	for _, k := range totals {
		cells = append(cells, fmt.Sprint(k))
	}
	residualRow(append(cells, fmt.Sprint(findings), "sum of the counts of the most common labels", fmt.Sprint(sum))...)
}

// printResidualLabels prints the number of panel labels at each severity
// level.
func printResidualLabels(res *residualResult) {
	fmt.Print("\n### R1. Panel Labels by Severity Level\n\n")
	residualHeader("Severity level", residualColFindings)
	total := 0
	for r, w := range rankWord {
		residualRow(w, fmt.Sprint(res.labels[r]))
		total += res.labels[r]
	}
	residualRow("total", fmt.Sprint(total))
}

// printResidualSets prints the classification at each threshold set.
func printResidualSets(res *residualResult) {
	fmt.Print("\n### R2. Classification at Each Threshold Set\n\n")
	residualHeader("Threshold set", residualColThresholds, residualColExact, "Overestimates", "Underestimates",
		residualColLoss, "Overestimated by two levels or more", "Underestimated by two levels or more")
	for _, s := range res.sets {
		residualRow(s.name, residualTriple(s.fit.t), fmt.Sprint(s.fit.exact), fmt.Sprint(s.fit.over),
			fmt.Sprint(s.fit.under), fmt.Sprint(s.fit.loss), fmt.Sprint(len(s.overFar)), fmt.Sprint(len(s.underFar)))
	}
	for _, s := range res.sets {
		fmt.Printf("\nPanel label (rows) against predicted severity level (columns), %s:\n\n", s.name)
		residualHeader(append([]string{residualColLabel}, rankWord...)...)
		for r, w := range rankWord {
			cells := []string{w}
			for p := range rankWord {
				cells = append(cells, fmt.Sprint(s.table[r][p]))
			}
			residualRow(cells...)
		}
		fmt.Printf("\nOverestimated by two levels or more, %d: %s\n", len(s.overFar), changedModelIDs(s.overFar))
		fmt.Printf("Underestimated by two levels or more, %d: %s\n", len(s.underFar), changedModelIDs(s.underFar))
	}
}

// printResidualLowest prints, for each threshold, the findings that bound it.
func printResidualLowest(res *residualResult) {
	fmt.Print("\n### R3. Findings That Bound Each Threshold\n\n")
	fmt.Println("Under the zero-underestimate condition a threshold does not exceed the lowest normalized score " +
		"among the findings labeled at or above its level.")
	zero := res.sets[residualSetZeroUnder].fit.t
	for i, list := range res.lowest {
		level := i + 1
		fmt.Printf("\nThreshold %s, %.4f at the zero-underestimate fit. The %d findings labeled %s or above "+
			"with the lowest normalized scores:\n\n", rankWord[level], residualThreshold(zero, level), len(list), rankWord[level])
		residualHeader("Order", residualColFinding, residualColLabel, residualColScore)
		for j, f := range list {
			residualRow(fmt.Sprint(j+1), f.point.id, rankWord[f.point.rank], residualScore(f.point.norm))
		}
	}
}

// printResidualUnder prints the findings that the fit with underestimates
// permitted underestimates.
func printResidualUnder(res *residualResult) {
	free := res.sets[residualSetFree].fit.t
	fmt.Printf("\n### R4. Findings That the Fit With Underestimates Permitted Underestimates\n\n%d findings.\n\n", len(res.under))
	residualHeader(residualColFinding, "Labeled set", "Title", residualColScore, "Predicted level", residualColLabel)
	for _, f := range res.under {
		residualRow(f.point.id, f.row.finding.set, residualCell(f.point.title), residualScore(f.point.norm),
			rankWord[free.predict(f.point)], rankWord[f.point.rank])
	}
}

// printResidualRemovals prints the fit without the underestimated findings
// and the steps of the greedy removal.
func printResidualRemovals(res *residualResult) {
	fmt.Print("\n### R5. Fits With Findings Left Out\n\n")
	fmt.Printf("The zero-underestimate fit without the %d findings of R4:\n\n", len(res.under))
	residualHeader(residualColFindings, residualColExact, "Overestimates", residualColLoss, residualColThresholds, "Leave-one-out")
	w := res.without
	residualRow(fmt.Sprint(res.withoutN), fmt.Sprint(w.exact), fmt.Sprint(w.over), fmt.Sprint(w.loss), residualTriple(w.t), residualLOO(w))
	fmt.Print("\nThe greedy removal. Each step removes the finding whose removal gives the most exact matches of the " +
		"zero-underestimate fit on the findings that remain. A tie takes the lower ordinal loss, then the id that sorts first. " +
		"Step 0 is the fit before any removal.\n\n")
	residualHeader("Step", "Removed", residualColFindings, residualColExact, "Share", residualColLoss, residualColThresholds)
	zero := res.sets[residualSetZeroUnder].fit
	residualRow("0", study5NoLabel, fmt.Sprint(len(res.findings)), fmt.Sprint(zero.exact), residualShare(zero.exact, len(res.findings)),
		fmt.Sprint(zero.loss), residualTriple(zero.t))
	for i, s := range res.steps {
		residualRow(fmt.Sprint(i+1), s.removed, fmt.Sprint(s.n), fmt.Sprint(s.fit.exact), residualShare(s.fit.exact, s.n),
			fmt.Sprint(s.fit.loss), residualTriple(s.fit.t))
	}
}

// printResidualStudied prints the evidence row of each studied finding, in
// two tables.
func printResidualStudied(res *residualResult) {
	fmt.Printf("\n### R6. Evidence of Each Studied Finding\n\n%d studied findings.\n\n", len(res.studied))
	residualHeader(residualColFinding, "Labeled set", "Title", "Source of the base", "Base", "Vector", "Classification")
	for _, f := range res.studied {
		residualRow(f.point.id, f.row.finding.set, residualCell(f.point.title), f.terms.source,
			fmt.Sprintf("%.1f", f.terms.base), f.terms.vector, f.row.finding.Classification)
	}
	cols := []string{residualColFinding, "Classification offset", "Proximate offsets", "Cross-tenant term",
		"Public-data-exposure term", residualColScore, "Published label"}
	for _, arm := range study5Arms {
		cols = append(cols, fmt.Sprintf("Arm %d", arm.n))
	}
	cols = append(cols, study5RaterNames...)
	fmt.Println()
	residualHeader(append(cols, "Replies differ")...)
	for _, f := range res.studied {
		cells := []string{f.point.id, residualScore(f.terms.class), residualScore(f.terms.proximate),
			residualScore(f.terms.crossTenant), residualScore(f.terms.publicData), residualScore(f.point.norm),
			rankWord[f.row.published]}
		for _, arm := range study5Arms {
			cells = append(cells, residualWord(f.arms[arm.n]))
		}
		for _, l := range f.personas {
			cells = append(cells, rankWord[l])
		}
		residualRow(append(cells, residualYes(f.split))...)
	}
}

// printResidualTests prints the two tests of cause of each studied finding.
func printResidualTests(res *residualResult) {
	free, d := res.sets[residualSetFree].fit, res.freeD
	fmt.Print("\n### R7. Two Tests of Cause\n\n")
	fmt.Printf("The model with underestimates permitted: exact %d, thresholds %s. "+
		"Score D with underestimates permitted on the same %d findings: exact %d, overestimates %d, underestimates %d, "+
		"ordinal loss %d, thresholds %s.\n", free.exact, residualTriple(free.t), len(res.findings), d.exact, d.over, d.under, d.loss, residualTriple(d.t))
	fmt.Printf("Replies of arm 3 with no level after all their attempts: %d. A reply with no level counts as a reply that differs.\n\n", res.noLevel)
	residualHeader(residualColFinding, "Level of the model", "Level of score D", residualColLabel, "Personas differ",
		"Arm 4 differs or has none", "Replies differ", "Label test", "Base test")
	for _, f := range res.studied {
		residualRow(f.point.id, rankWord[free.t.predict(f.point)], rankWord[d.t.predict(f.pointD)], rankWord[f.point.rank],
			residualYes(f.personasDiffer), residualYes(f.armDiffer), residualYes(f.split), residualYes(f.labelTest), residualYes(f.baseTest))
	}
}

// printResidualSizes prints the groups of the population counted by the two
// tests of cause.
func printResidualSizes(res *residualResult) {
	fmt.Print("\n### R8. Sizes\n\n")
	residualHeader("Group", residualColFindings, "Label test only", "Base test only", "Both", "Neither")
	for _, s := range res.sizes {
		residualRow(s.name, fmt.Sprint(s.n), fmt.Sprint(s.labelOnly), fmt.Sprint(s.baseOnly), fmt.Sprint(s.both), fmt.Sprint(s.neither))
	}
}

// residualRow prints one row of a Markdown table.
func residualRow(cells ...string) {
	fmt.Println("| " + strings.Join(cells, " | ") + " |")
}

// residualHeader prints the header row and the separator row of a Markdown
// table.
func residualHeader(cells ...string) {
	residualRow(cells...)
	sep := make([]string, len(cells))
	for i := range sep {
		sep[i] = "---"
	}
	residualRow(sep...)
}

// residualCell escapes the column separator of a Markdown table in s.
func residualCell(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

// residualScore formats a normalized score or a term.
func residualScore(v float64) string { return fmt.Sprintf("%.4f", v) }

// residualTriple formats the three thresholds of t.
func residualTriple(t triple) string {
	return residualScore(t.narrow) + ", " + residualScore(t.disruptive) + ", " + residualScore(t.debilitating)
}

// residualThreshold returns the threshold of t at a level above minimal.
func residualThreshold(t triple, level int) float64 {
	switch level {
	case 1:
		return t.narrow
	case 2:
		return t.disruptive
	default:
		return t.debilitating
	}
}

// residualShare formats exact as a share of n.
func residualShare(exact, n int) string { return fmt.Sprintf("%.1f%%", 100*float64(exact)/float64(n)) }

// residualLOO formats the leave-one-out figure of a fit, or n/a when the fit
// has none.
func residualLOO(f study5Fit) string {
	if math.IsNaN(f.loo) {
		return study5NotAvailable
	}
	return fmt.Sprintf("%.1f%%", 100*f.loo)
}

// residualWord returns the word of a rank, or none for residualNoLabel.
func residualWord(rank int) string {
	if rank == residualNoLabel {
		return study5NoLabel
	}
	return rankWord[rank]
}

// residualYes formats a test or a flag.
func residualYes(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
