package main

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"time"
)

// The bootstrap study states how far each threshold of a zero-underestimate
// fit moves when the labeled findings change. One replicate draws n findings
// with replacement from the n findings of a fit, each finding equally likely,
// and fits the three thresholds to the drawn findings with no underestimate
// permitted. For each threshold the study prints percentiles of the replicate
// values, the count of distinct values and the share of replicates whose value
// equals the value of the record. It classifies the findings that each draw
// left out at the thresholds of that replicate. The draws come from the PCG
// generator with a fixed seed, so a run is repeatable.

const (
	// bootstrapReplicates is the default number of replicates of each fit.
	bootstrapReplicates = 2000
	// bootstrapSeed is the default seed of the generator of each fit.
	bootstrapSeed uint64 = 20261221
	// bootstrapPerMille is the denominator of bootstrapPercentiles.
	bootstrapPerMille = 1000
	// bootstrapThresholds is the number of thresholds of a fit: the lower
	// bounds of narrow, disruptive and debilitating.
	bootstrapThresholds = 3
	// flagOut is the flag that names the data directory of a command.
	flagOut = "-out"
)

// bootstrapPercentiles are the percentiles that the study prints, in tenths
// of a percent, so that the rank ceil(p * B) is computed in whole numbers.
var bootstrapPercentiles = []int{25, 500, 975}

// bootstrapSet is the findings of one fit, each with its normalized score and
// its label.
type bootstrapSet struct {
	name   string
	points []labeledPoint
}

// bootstrapReplicate is one replicate of a fit. t is the zero-underestimate
// fit on the drawn findings, and feasible is false when no thresholds meet the
// condition. absent records that the drawn findings hold no finding of at
// least one severity level. notDrawn counts the findings that the draw left
// out, and exact and under count those of them that t classifies at their
// label and below their label.
type bootstrapReplicate struct {
	t                      triple
	feasible, absent       bool
	notDrawn, exact, under int
}

// bootstrapThreshold holds the figures of one threshold. fitted is its value
// in the fit on all the findings, which is the value of the record.
// percentiles are the replicate values at bootstrapPercentiles, distinct is
// the count of distinct replicate values, and same is the count of replicates
// whose value equals fitted to four decimal places.
type bootstrapThreshold struct {
	fitted         float64
	percentiles    []float64
	distinct, same int
}

// bootstrapFit holds every figure of one fit. fitted is the
// zero-underestimate fit on all n findings, replicates are its replicates and
// thresholds the figures of narrow, disruptive and debilitating. meanExact
// and meanUnder are the mean shares of the findings not drawn that a
// replicate classifies at and below their label, over the replicates that
// left a finding out. withUnder counts the replicates with at least one
// underestimate among the findings not drawn, noneLeft the replicates that
// drew every finding, and absent the replicates whose drawn findings hold no
// finding of at least one severity level.
type bootstrapFit struct {
	name                        string
	n                           int
	fitted                      triple
	replicates                  []bootstrapReplicate
	thresholds                  [bootstrapThresholds]bootstrapThreshold
	meanExact, meanUnder        float64
	withUnder, noneLeft, absent int
}

// bootstrapOptions are the arguments of the bootstrap command.
type bootstrapOptions struct {
	dir        string
	replicates int
	seed       uint64
}

// cmdBootstrap prints the bootstrap study of the three fits and its run time.
// It computes every figure before it prints any, so a failed input prints
// nothing.
func cmdBootstrap(args []string) error {
	start := time.Now()
	o, err := bootstrapArgs(args)
	if err != nil {
		return err
	}
	sets, err := bootstrapSets(o.dir)
	if err != nil {
		return err
	}
	fits := make([]bootstrapFit, 0, len(sets))
	for _, s := range sets {
		f, err := bootstrapRun(s, o.replicates, o.seed)
		if err != nil {
			return err
		}
		fits = append(fits, f)
	}
	printBootstrap(fits, o)
	fmt.Printf("\nRun time: %s.\n", time.Since(start).Round(time.Millisecond))
	return nil
}

// bootstrapArgs reads -out DIR, -replicates N and -seed N from args. A
// missing value, a count below one, a seed that is not a whole number and an
// unknown argument are refused. The arguments are read as pairs of a flag and
// its value, so no read indexes past the end of args.
func bootstrapArgs(args []string) (bootstrapOptions, error) {
	o := bootstrapOptions{dir: outDir(args), replicates: bootstrapReplicates, seed: bootstrapSeed}
	// An index loop, not a range over a function: the public export declares
	// go 1.22, which has no range over a function.
	for start := 0; start < len(args); start += 2 {
		pair := args[start:min(start+2, len(args))]
		name := pair[0]
		if len(pair) < 2 {
			return o, fmt.Errorf("%s takes a value", name)
		}
		value := pair[1]
		var err error
		switch name {
		case flagOut:
		case "-replicates":
			o.replicates, err = study5CountFlag(name, value, math.MaxInt)
		case "-seed":
			if o.seed, err = strconv.ParseUint(value, 10, 64); err != nil {
				err = fmt.Errorf("-seed takes a whole number from 0 to %d, got %q", uint64(math.MaxUint64), value)
			}
		default:
			err = fmt.Errorf("unknown argument %q", name)
		}
		if err != nil {
			return o, err
		}
	}
	return o, nil
}

// bootstrapSets reads the inputs of the study5 command from dir and returns
// the findings of the three fits. Fit 1 is the frozen model, score A, on the
// main labeled set with the published panel labels. Fit 2 is the changed
// model after the changes on the same findings with the same labels. Fit 3 is
// the changed model after the changes on the findings with a panel label in
// arm 3 of Study 5, with those labels.
func bootstrapSets(dir string) ([]bootstrapSet, error) {
	d, err := loadStudy5Data(dir)
	if err != nil {
		return nil, err
	}
	// The figures of changedModelAmend other than its points are not read
	// here, so its fit of score B is left empty and each of its own fits is
	// the zero-underestimate fit with no leave-one-out figure.
	amended, err := changedModelAmend(dir, d.rows, study5Fit{}, study5Fitter{zeroUnder: residualZeroUnder})
	if err != nil {
		return nil, err
	}
	var mainRows []study5Row
	var changed []labeledPoint
	for i, r := range d.rows {
		if r.finding.set == setGolden {
			mainRows = append(mainRows, r)
			changed = append(changed, amended.points[i])
		}
	}
	findings, err := residualFindings(dir, d)
	if err != nil {
		return nil, err
	}
	arm3 := make([]labeledPoint, len(findings))
	for i, f := range findings {
		arm3[i] = f.point
	}
	return []bootstrapSet{
		{name: "Fit 1. Frozen Model (Score A), Main Labeled Set, Published Panel Labels", points: changedModelPoints(mainRows, study5ScoreA)},
		{name: "Fit 2. Changed Model After the Changes, Main Labeled Set, Published Panel Labels", points: changed},
		{name: "Fit 3. Changed Model After the Changes, Panel Labels of Arm 3 of Study 5", points: arm3},
	}, nil
}

// bootstrapDraws returns b draws of n indexes in [0, n), each index drawn
// with replacement and equally likely. The generator is PCG with seed as its
// first word and zero as its second, so one seed gives the same draws.
func bootstrapDraws(n, b int, seed uint64) [][]int {
	r := rand.New(rand.NewPCG(seed, 0)) // #nosec G404 -- a seeded generator makes the resampling repeatable; no secret depends on it
	draws := make([][]int, b)
	for i := range draws {
		draw := make([]int, n)
		for j := range draw {
			draw[j] = r.IntN(n)
		}
		draws[i] = draw
	}
	return draws
}

// errBootstrapNoFindings is the error of bootstrapRun on a set with no
// findings, which has no candidate cut to fit.
var errBootstrapNoFindings = errors.New("no findings to resample")

// bootstrapRun fits the thresholds of s on all its findings and on b
// replicates drawn with seed, and computes the figures of the fit. It fails
// with errBootstrapNoFindings when s has no findings, and when a fit has no
// thresholds that meet the zero-underestimate condition.
func bootstrapRun(s bootstrapSet, b int, seed uint64) (bootstrapFit, error) {
	if len(s.points) == 0 {
		return bootstrapFit{}, fmt.Errorf("%s: %w", s.name, errBootstrapNoFindings)
	}
	t, ordinal := residualFitConstrained(s.points)
	if ordinal == math.MaxInt {
		return bootstrapFit{}, fmt.Errorf("%s: no thresholds meet the zero-underestimate condition on the %d findings", s.name, len(s.points))
	}
	draws := bootstrapDraws(len(s.points), b, seed)
	reps := make([]bootstrapReplicate, b)
	residualEach(b, func(i int) { reps[i] = bootstrapReplicateOf(s.points, draws[i]) })
	for i, r := range reps {
		if !r.feasible {
			return bootstrapFit{}, fmt.Errorf("%s: replicate %d: no thresholds meet the zero-underestimate condition", s.name, i+1)
		}
	}
	f := bootstrapFit{name: s.name, n: len(s.points), fitted: t, replicates: reps}
	f.summarize()
	return f, nil
}

// bootstrapReplicateOf fits the thresholds to the findings of points that
// draw names and classifies the findings of points that draw left out.
func bootstrapReplicateOf(points []labeledPoint, draw []int) bootstrapReplicate {
	drawn := make([]labeledPoint, len(draw))
	in := make([]bool, len(points))
	levels := make([]bool, len(rankWord))
	for j, k := range draw {
		drawn[j], in[k] = points[k], true
		levels[points[k].rank] = true
	}
	t, ordinal := residualFitConstrained(drawn)
	rep := bootstrapReplicate{t: t, feasible: ordinal != math.MaxInt, absent: slices.Contains(levels, false)}
	for k, p := range points {
		if in[k] {
			continue
		}
		rep.notDrawn++
		switch pred := t.predict(p); {
		case pred == p.rank:
			rep.exact++
		case pred < p.rank:
			rep.under++
		}
	}
	return rep
}

// summarize computes the figures of each threshold and of the findings not
// drawn from the replicates of f.
func (f *bootstrapFit) summarize() {
	for k := range f.thresholds {
		values := make([]float64, len(f.replicates))
		for i, r := range f.replicates {
			values[i] = residualThreshold(r.t, k+1)
		}
		f.thresholds[k] = bootstrapThresholdOf(residualThreshold(f.fitted, k+1), values)
	}
	var exact, under float64
	left := 0
	for _, r := range f.replicates {
		if r.absent {
			f.absent++
		}
		if r.notDrawn == 0 {
			f.noneLeft++
			continue
		}
		left++
		exact += float64(r.exact) / float64(r.notDrawn)
		under += float64(r.under) / float64(r.notDrawn)
		if r.under > 0 {
			f.withUnder++
		}
	}
	f.meanExact, f.meanUnder = math.NaN(), math.NaN()
	if left > 0 {
		f.meanExact, f.meanUnder = exact/float64(left), under/float64(left)
	}
}

// bootstrapThresholdOf computes the figures of one threshold whose value in
// the fit on all the findings is fitted and whose replicate values are
// values. The percentile p is the value at rank ceil(p * B) of the B values
// in ascending order.
func bootstrapThresholdOf(fitted float64, values []float64) bootstrapThreshold {
	// A sorted copy made with go 1.21 functions: the public export declares
	// go 1.22, which has no iterator form of these.
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	th := bootstrapThreshold{fitted: fitted, distinct: len(slices.Compact(slices.Clone(sorted)))}
	for _, p := range bootstrapPercentiles {
		rank := (p*len(sorted) + bootstrapPerMille - 1) / bootstrapPerMille
		th.percentiles = append(th.percentiles, sorted[rank-1])
	}
	record := residualScore(fitted)
	for _, v := range values {
		if residualScore(v) == record {
			th.same++
		}
	}
	return th
}

// printBootstrap prints every figure of the bootstrap study as Markdown
// tables.
func printBootstrap(fits []bootstrapFit, o bootstrapOptions) {
	fmt.Println("## Bootstrap Intervals of the Three Thresholds")
	fmt.Printf("\nEach replicate draws n findings with replacement from the n findings of a fit, each finding equally likely, "+
		"and fits the three thresholds to the drawn findings with no underestimate permitted. "+
		"Replicates of each fit: %d. Seed of the PCG generator: %d. Each fit draws from its own generator with that seed. "+
		"The percentile p is the value at rank ceil(p * B) of the B replicate values in ascending order. "+
		"The adjusted score in parentheses is the normalized score times %.1f.\n", o.replicates, o.seed, maxImpactScalar)
	for _, f := range fits {
		printBootstrapFit(f)
	}
}

// printBootstrapFit prints the figures of one fit.
func printBootstrapFit(f bootstrapFit) {
	b := len(f.replicates)
	fmt.Printf("\n### %s\n\n%d findings. The zero-underestimate fit on all of them: %s.\n\n", f.name, f.n, residualTriple(f.fitted))
	cols := []string{"Threshold", "Value of the record"}
	for _, p := range bootstrapPercentiles {
		cols = append(cols, strconv.FormatFloat(float64(p)/10, 'f', -1, 64)+"th percentile")
	}
	residualHeader(append(cols, "Distinct values", "Equal to the record")...)
	for k, th := range f.thresholds {
		cells := []string{rankWord[k+1], bootstrapValue(th.fitted)}
		for _, v := range th.percentiles {
			cells = append(cells, bootstrapValue(v))
		}
		residualRow(append(cells, fmt.Sprint(th.distinct), bootstrapCount(th.same, b))...)
	}
	fmt.Println()
	residualHeader("Figure", "Value")
	residualRow("Mean share of exact matches among the findings not drawn", bootstrapPercent(f.meanExact))
	residualRow("Mean share of underestimates among the findings not drawn", bootstrapPercent(f.meanUnder))
	residualRow("Replicates with at least one underestimate among the findings not drawn", bootstrapCount(f.withUnder, b))
	residualRow("Replicates that drew every finding", fmt.Sprint(f.noneLeft))
	residualRow("Replicates whose drawn findings hold no finding of at least one severity level", fmt.Sprint(f.absent))
}

// bootstrapValue formats a normalized score and its adjusted score.
func bootstrapValue(v float64) string {
	return fmt.Sprintf("%s (%.3f)", residualScore(v), v*maxImpactScalar)
}

// bootstrapCount formats k of the n replicates and its share.
func bootstrapCount(k, n int) string {
	return fmt.Sprintf("%d of %d (%s)", k, n, bootstrapPercent(float64(k)/float64(n)))
}

// bootstrapPercent formats a share as a percentage, or n/a for no share.
func bootstrapPercent(v float64) string {
	if math.IsNaN(v) {
		return study5NotAvailable
	}
	return fmt.Sprintf("%.1f%%", 100*v)
}
