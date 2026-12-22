package main

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

// bootstrapTestReplicates is the number of replicates of the pinned figures
// of fit 2.
const bootstrapTestReplicates = 200

// bootstrapRecord holds, for each fit in the order of bootstrapSets, the
// number of findings and the thresholds that the fit record states.
var bootstrapRecord = []struct {
	n          int
	thresholds string
}{
	{94, "0.1095, 0.3083, 0.4924"},
	{94, "0.1500, 0.3362, 0.4714"},
	{121, "0.0524, 0.2105, 0.2595"},
}

// bootstrapFit2Figures is the printed figures of fit 2 at
// bootstrapTestReplicates replicates and the default seed, from the first
// run.
const bootstrapFit2Figures = `
### Fit 2. Changed Model After the Changes, Main Labeled Set, Published Panel Labels

94 findings. The zero-underestimate fit on all of them: 0.1500, 0.3362, 0.4714.

| Threshold | Value of the record | 2.5th percentile | 50th percentile | 97.5th percentile | Distinct values | Equal to the record |
| --- | --- | --- | --- | --- | --- | --- |
| narrow | 0.1500 (3.150) | 0.1333 (2.800) | 0.1500 (3.150) | 0.1814 (3.810) | 10 | 91 of 200 (45.5%) |
| disruptive | 0.3362 (7.060) | 0.3320 (6.972) | 0.3362 (7.060) | 0.3476 (7.300) | 10 | 117 of 200 (58.5%) |
| debilitating | 0.4714 (9.900) | 0.4613 (9.688) | 0.4714 (9.900) | 0.5126 (10.765) | 13 | 81 of 200 (40.5%) |

| Figure | Value |
| --- | --- |
| Mean share of exact matches among the findings not drawn | 86.5% |
| Mean share of underestimates among the findings not drawn | 2.8% |
| Replicates with at least one underestimate among the findings not drawn | 119 of 200 (59.5%) |
| Replicates that drew every finding | 0 |
| Replicates whose drawn findings hold no finding of at least one severity level | 0 |
`

// bootstrapTestData holds the findings of the three fits, read once for the
// tests of this file.
var bootstrapTestData struct {
	once sync.Once
	sets []bootstrapSet
	err  error
}

// bootstrapTestSets returns the findings of the three fits of the real data
// directory.
func bootstrapTestSets(t *testing.T) []bootstrapSet {
	t.Helper()
	bootstrapTestData.once.Do(func() {
		bootstrapTestData.sets, bootstrapTestData.err = bootstrapSets(fitDataDir)
	})
	if bootstrapTestData.err != nil {
		t.Fatal(bootstrapTestData.err)
	}
	if got := len(bootstrapTestData.sets); got != len(bootstrapRecord) {
		t.Fatalf("%d fits, want %d", got, len(bootstrapRecord))
	}
	return bootstrapTestData.sets
}

// TestBootstrapPositiveControl holds the fit of each set on its own findings
// equal to the thresholds of the record. A replicate interval means nothing
// when the fit it resamples is not the fit of the record.
func TestBootstrapPositiveControl(t *testing.T) {
	for i, s := range bootstrapTestSets(t) {
		w := bootstrapRecord[i]
		tr, ordinal := residualFitConstrained(s.points)
		if got := residualTriple(tr); len(s.points) != w.n || ordinal == math.MaxInt || got != w.thresholds {
			t.Errorf("%s: the fit on its own %d findings gives %s, want the record %s on %d findings",
				s.name, len(s.points), got, w.thresholds, w.n)
		}
	}
}

// TestBootstrapFit2Figures holds the figures of fit 2 at 200 replicates and
// the default seed equal to those of the first run, with and without the race
// detector.
func TestBootstrapFit2Figures(t *testing.T) {
	f, err := bootstrapRun(bootstrapTestSets(t)[1], bootstrapTestReplicates, bootstrapSeed)
	if err != nil {
		t.Fatal(err)
	}
	if got := captureStdout(t, func() { printBootstrapFit(f) }); got != bootstrapFit2Figures {
		t.Errorf("the figures of fit 2 at %d replicates and seed %d:\n%s\nwant:\n%s", bootstrapTestReplicates, bootstrapSeed, got, bootstrapFit2Figures)
	}
}

// TestBootstrapSeed holds the draws and the printed figures of one seed equal
// across two runs, and the draws of a second seed different.
func TestBootstrapSeed(t *testing.T) {
	const n, b = 94, 20
	a := bootstrapDraws(n, b, bootstrapSeed)
	if len(a) != b {
		t.Fatalf("%d draws, want %d", len(a), b)
	}
	for i, d := range a {
		if len(d) != n || slices.Min(d) < 0 || slices.Max(d) >= n {
			t.Fatalf("draw %d holds %d indexes from %d to %d, want %d in [0, %d)", i, len(d), slices.Min(d), slices.Max(d), n, n)
		}
	}
	if !reflect.DeepEqual(a, bootstrapDraws(n, b, bootstrapSeed)) {
		t.Error("two draws with one seed differ")
	}
	if reflect.DeepEqual(a, bootstrapDraws(n, b, bootstrapSeed+1)) {
		t.Error("a second seed gives the same draws")
	}
	s := bootstrapTestSets(t)[1]
	figures := func() string {
		f, err := bootstrapRun(s, b, bootstrapSeed)
		if err != nil {
			t.Fatal(err)
		}
		return captureStdout(t, func() { printBootstrapFit(f) })
	}
	if p, q := figures(), figures(); p != q || !strings.Contains(p, "| narrow |") {
		t.Errorf("two runs with one seed print different figures:\n%s\n%s", p, q)
	}
}

// TestBootstrapWideGaps fits a hand-built set whose levels are separated by
// wide gaps. Every replicate value of each threshold lies inside the gap
// below its level, and every finding not drawn is classified at its label.
func TestBootstrapWideGaps(t *testing.T) {
	var points []labeledPoint
	for level := range rankWord {
		for j := 0; j < 10; j++ {
			points = append(points, labeledPoint{id: rankWord[level] + string(rune('0'+j)), norm: 0.25*float64(level) + 0.01*float64(j), rank: level})
		}
	}
	f, err := bootstrapRun(bootstrapSet{name: "wide gaps", points: points}, bootstrapTestReplicates, bootstrapSeed)
	if err != nil {
		t.Fatal(err)
	}
	if f.absent != 0 || f.noneLeft != 0 {
		t.Fatalf("%d replicates with an absent level and %d with no finding left out, want 0 and 0", f.absent, f.noneLeft)
	}
	for level := 1; level < len(rankWord); level++ {
		lo, hi := math.Inf(-1), math.Inf(1)
		for _, p := range points {
			if p.rank < level {
				lo = max(lo, p.norm)
			} else {
				hi = min(hi, p.norm)
			}
		}
		for i, r := range f.replicates {
			if v := residualThreshold(r.t, level); v <= lo || v >= hi {
				t.Errorf("replicate %d: the threshold of %s is %.4f, outside the gap (%.4f, %.4f)", i+1, rankWord[level], v, lo, hi)
			}
		}
	}
	if f.meanExact != 1 || f.meanUnder != 0 || f.withUnder != 0 {
		t.Errorf("findings not drawn: exact %.4f, under %.4f, %d replicates with an underestimate; want 1, 0 and 0", f.meanExact, f.meanUnder, f.withUnder)
	}
}

// TestBootstrapPercentileRank holds the percentile p at rank ceil(p * B) of
// the B values in ascending order, for B of 200 and of 2,000.
func TestBootstrapPercentileRank(t *testing.T) {
	for _, c := range []struct {
		b    int
		want []float64
	}{
		{200, []float64{5, 100, 195}},
		{2000, []float64{50, 1000, 1950}},
	} {
		values := make([]float64, c.b)
		for i := range values {
			values[i] = float64(c.b - i)
		}
		th := bootstrapThresholdOf(100, values)
		if !reflect.DeepEqual(th.percentiles, c.want) || th.distinct != c.b || th.same != 1 {
			t.Errorf("B %d: percentiles %v, distinct %d, same %d; want %v, %d and 1", c.b, th.percentiles, th.distinct, th.same, c.want, c.b)
		}
	}
}

// TestBootstrapRunRefusesNoFindings holds bootstrapRun to errBootstrapNoFindings
// on a set with no findings. A panic of the fit is recovered and reported as
// the error, so the assertion names it.
func TestBootstrapRunRefusesNoFindings(t *testing.T) {
	run := func() (err error) {
		// A named function, not a closure called in place: the public export
		// guard refuses an empty parenthesis after a closing brace.
		recovered := func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("panic: %v", r)
			}
		}
		defer recovered()
		_, err = bootstrapRun(bootstrapSet{name: "empty"}, bootstrapTestReplicates, bootstrapSeed)
		return err
	}
	if err := run(); !errors.Is(err, errBootstrapNoFindings) || err.Error() != "empty: "+errBootstrapNoFindings.Error() {
		t.Errorf("bootstrapRun on a set with no findings: err = %v, want %q", err, "empty: "+errBootstrapNoFindings.Error())
	}
}

// TestBootstrapArgs holds the defaults of the command and refuses a missing
// value, a count below one, a seed that is not a whole number and an unknown
// argument.
func TestBootstrapArgs(t *testing.T) {
	if o, err := bootstrapArgs(nil); err != nil || o != (bootstrapOptions{dir: ".", replicates: 2000, seed: 20261221}) {
		t.Errorf("the defaults read %+v, %v", o, err)
	}
	o, err := bootstrapArgs([]string{"-out", "d", "-replicates", "7", "-seed", "0"})
	if err != nil || o != (bootstrapOptions{dir: "d", replicates: 7, seed: 0}) {
		t.Errorf("the options read %+v, %v", o, err)
	}
	for _, args := range [][]string{{"-replicates", "0"}, {"-replicates"}, {"-seed", "-1"}, {"-seed", "x"}, {"-nope", "1"}, {"-out"}} {
		if _, err := bootstrapArgs(args); err == nil {
			t.Errorf("the arguments %q were accepted", args)
		}
	}
}

// TestBootstrapArgsFlagWithoutValue refuses a flag with no value at the end
// of the arguments, with an error that names the flag, whether the flag is
// the only, the second or the third argument pair.
func TestBootstrapArgsFlagWithoutValue(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-seed"}, "-seed takes a value"},
		{[]string{"-out", "d", "-replicates"}, "-replicates takes a value"},
		{[]string{"-out", "d", "-replicates", "7", "-out"}, "-out takes a value"},
	} {
		_, err := bootstrapArgs(c.args)
		if err == nil || err.Error() != c.want {
			t.Errorf("the arguments %q: error %v, want %q", c.args, err, c.want)
		}
	}
}

// TestBootstrapCommand runs the command at two replicates on the real data
// directory and refuses a directory that holds no inputs.
func TestBootstrapCommand(t *testing.T) {
	var err error
	out := captureStdout(t, func() {
		err = cmdBootstrap([]string{"-out", fitDataDir, "-replicates", "2", "-seed", "7"})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Replicates of each fit: 2. Seed of the PCG generator: 7.", "\n### Fit 1. ", "\n### Fit 2. ", "\n### Fit 3. ", "\nRun time: "} {
		if !strings.Contains(out, want) {
			t.Errorf("the output holds no %q:\n%s", want, out)
		}
	}
	if err := cmdBootstrap([]string{"-out", t.TempDir()}); err == nil {
		t.Error("a directory with no inputs was accepted")
	}
}
