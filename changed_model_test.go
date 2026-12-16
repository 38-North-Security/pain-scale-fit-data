package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// changedModelTestFits returns the fits of the changed-model command. Under
// the race detector the zero-underestimate fit skips its leave-one-out
// figure, which fits the thresholds once per finding, and keeps its
// refusal of a set with no feasible thresholds.
func changedModelTestFits() study5Fitter {
	if !raceDetector {
		return study5CommandFits()
	}
	return study5Fitter{zeroUnder: func(points []labeledPoint) study5Fit {
		tr, ordinal, _ := fitBestConstrained(points)
		if ordinal == math.MaxInt {
			return study5Fit{loo: math.NaN()}
		}
		return study5At(points, tr)
	}}
}

// changedModelOutput runs fn and returns what it prints. The output is
// drained while fn runs: captureStdout reads only after fn returns, and an
// output larger than the buffer of the pipe (4 KB on Windows) then blocks fn.
func changedModelOutput(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan string)
	go study5Drain(r, done)
	old := os.Stdout
	os.Stdout = w
	fn()
	os.Stdout = old
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return <-done
}

// changedModelWant is one fit line of the changed-model command. loo is the
// leave-one-out accuracy in percent, and NaN where the line prints none.
type changedModelWant struct {
	name                     string
	exact, over, under, loss int
	n                        int
	loo                      float64
	t                        triple
}

// check reports each figure of got that differs from w.
func (w changedModelWant) check(t *testing.T, got study5Fit, n int) {
	t.Helper()
	if !got.feasible || got.exact != w.exact || got.over != w.over || got.under != w.under || got.loss != w.loss || n != w.n {
		t.Errorf("%s: feasible %v, exact %d/%d, over %d, under %d, loss %d, want exact %d/%d, over %d, under %d, loss %d",
			w.name, got.feasible, got.exact, n, got.over, got.under, got.loss, w.exact, w.n, w.over, w.under, w.loss)
	}
	for _, c := range []struct {
		name      string
		got, want float64
	}{{"Narrow", got.t.narrow, w.t.narrow}, {"Disruptive", got.t.disruptive, w.t.disruptive}, {"Debilitating", got.t.debilitating, w.t.debilitating}} {
		if math.Round(10000*c.got)/10000 != c.want {
			t.Errorf("%s: the %s threshold is %.4f, want %.4f", w.name, c.name, c.got, c.want)
		}
	}
	switch {
	case math.IsNaN(w.loo):
		if !math.IsNaN(got.loo) {
			t.Errorf("%s: leave-one-out accuracy %v, want none", w.name, got.loo)
		}
	case raceDetector:
	default:
		if g := math.Round(1000*got.loo) / 10; g != w.loo {
			t.Errorf("%s: leave-one-out accuracy %.1f%%, want %.1f%%", w.name, g, w.loo)
		}
	}
}

// TestChangedModelFigures holds every figure of the changed-model command
// equal to the figures of its first run on the data of the repository. The
// frozen model on the main labeled set and the fit of score B to the arm 3
// panel labels are the figures that the fit record already states. Under the
// race detector the test skips the leave-one-out figures and logs the skip.
func TestChangedModelFigures(t *testing.T) {
	r, err := changedModelFit(study5SheetDataDir, changedModelTestFits())
	if err != nil {
		t.Fatal(err)
	}
	if raceDetector {
		t.Log("race detector: the leave-one-out figures are skipped")
	}
	if len(r.rows) != study5FindingCount {
		t.Fatalf("%d findings, want %d", len(r.rows), study5FindingCount)
	}
	fitted := triple{narrow: 0.1500, disruptive: 0.3362, debilitating: 0.4714}
	nan := math.NaN()
	for _, c := range []struct {
		want changedModelWant
		got  study5Fit
		n    int
	}{
		{changedModelWant{"score B, main labeled set", 84, 10, 0, 10, 94, 86.2, fitted}, r.main.changed, r.main.n},
		{changedModelWant{"score A, main labeled set", 84, 10, 0, 10, 94, 89.4, lockedThresholds}, r.main.frozen, r.main.n},
		{changedModelWant{"score B, outside the main labeled set", 28, 8, 5, 13, 41, nan, fitted}, r.outside.changed, r.outside.n},
		{changedModelWant{"score A, outside the main labeled set", 29, 12, 0, 12, 41, nan, lockedThresholds}, r.outside.frozen, r.outside.n},
		{changedModelWant{"score B, arm 3 panel labels", 58, 63, 0, 90, 121, 44.6, triple{0.0524, 0.2105, 0.2595}}, r.arm3, r.arm3N},
	} {
		c.want.check(t, c.got, c.n)
	}
	if r.main.frozen.t != lockedThresholds || r.outside.frozen.t != lockedThresholds {
		t.Errorf("score A is cut at %+v and %+v, want the frozen thresholds %+v", r.main.frozen.t, r.outside.frozen.t, lockedThresholds)
	}
	if r.outside.changed.t != r.main.changed.t {
		t.Errorf("score B outside the main labeled set is cut at %+v, want the thresholds of the main labeled set %+v",
			r.outside.changed.t, r.main.changed.t)
	}
	// Each row: id, level under score A, level under score B, arm 3 panel
	// label, published panel label.
	wantDiffs := []string{
		"G19 narrow minimal minimal minimal",
		"G55 disruptive debilitating debilitating disruptive",
		"G92 disruptive narrow minimal narrow",
		"G93 debilitating disruptive debilitating debilitating",
		"G94 debilitating disruptive debilitating debilitating",
		"G95 debilitating disruptive debilitating debilitating",
		"G100 narrow minimal minimal minimal",
		"G104 debilitating disruptive debilitating debilitating",
		"G106 debilitating disruptive debilitating debilitating",
		"G111 disruptive narrow minimal narrow",
		"G112 debilitating disruptive debilitating disruptive",
	}
	var gotDiffs []string
	for _, d := range study5Differences(r.rows, r.fits, study5ScoreB) {
		gotDiffs = append(gotDiffs, strings.Join([]string{d.id, rankWord[d.levelA], rankWord[d.levelBest], d.label, d.published}, " "))
	}
	if !slices.Equal(gotDiffs, wantDiffs) {
		t.Errorf("the findings whose level differs:\n got %q\nwant %q", gotDiffs, wantDiffs)
	}
	out := changedModelOutput(t, func() { printChangedModel(r) })
	for _, want := range []string{
		"Main labeled set, published panel labels, 94 findings:",
		"  B    zero underestimates    exact  84/94  over  10  under   0  loss  10  LOO ",
		"  A    frozen thresholds      exact  84/94  over  10  under   0  loss  10  LOO ",
		"The 41 labeled findings outside the main labeled set, published panel labels:",
		fmt.Sprintf("  B    main set thresholds    exact %3d/%d  over   8  under   5  loss  13  LOO %6s  {0.1500, 0.3362, 0.4714}", 28, 41, study5NotAvailable),
		fmt.Sprintf("  A    frozen thresholds      exact %3d/%d  over  12  under   0  loss  12  LOO %6s  {0.1095, 0.3083, 0.4924}", 29, 41, study5NotAvailable),
		"Findings whose level differs between score A and score B:",
		"Score B fitted to the arm 3 panel labels, 121 of the 135 findings labeled:",
		fmt.Sprintf("  B    zero underestimates    exact %3d/%d  over  63  under   0  loss  90  LOO ", 58, 121),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not hold %q:\n%s", want, out)
		}
	}
	var printedIDs, wantIDs []string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "  ") && strings.Contains(line, " Study 5 label ") && !strings.Contains(line, " frozen ") {
			printedIDs = append(printedIDs, strings.Fields(line)[0])
		}
	}
	for _, d := range wantDiffs {
		wantIDs = append(wantIDs, strings.Fields(d)[0])
	}
	if !slices.Equal(printedIDs, wantIDs) {
		t.Errorf("the output prints the rows of differences %v, want %v", printedIDs, wantIDs)
	}
}

// TestChangedModelAmendedFigures holds every figure of the changed model
// after the amendment equal to the figures of its first run on the data of
// the repository, and holds the five findings whose score the amendment
// changes to that list.
func TestChangedModelAmendedFigures(t *testing.T) {
	r, err := changedModelFit(study5SheetDataDir, changedModelTestFits())
	if err != nil {
		t.Fatal(err)
	}
	a := r.amended
	fitted := triple{narrow: 0.1500, disruptive: 0.3362, debilitating: 0.4714}
	changedModelWant{"after the amendment, main labeled set", 84, 10, 0, 10, 94, 86.2, fitted}.check(t, a.main, r.main.n)
	changedModelWant{"after the amendment, outside the main labeled set", 31, 9, 1, 10, 41, math.NaN(), fitted}.check(t, a.outside, r.outside.n)

	var moves []string
	for _, m := range a.moves {
		moves = append(moves, fmt.Sprintf("%s %.4f %.4f", m.id, m.before, m.after))
	}
	wantMoves := []string{
		"G93 0.4286 0.5200", "G94 0.4286 0.5200", "G95 0.4286 0.5200", "G96 0.3929 0.4767", "G106 0.4286 0.4762",
	}
	if !slices.Equal(moves, wantMoves) {
		t.Errorf("the findings whose score the amendment changes:\n got %q\nwant %q", moves, wantMoves)
	}

	// Each row: model, exact and overestimates before the KEV minimum rating,
	// the underestimated findings before it, then the same three after it.
	wantTallies := []string{
		"frozen model 113 22 [] 107 28 []",
		"changed model 112 18 [G93 G94 G95 G104 G106] 107 24 [G93 G94 G95 G106]",
		"after the amendment 115 19 [G104] 110 25 []",
	}
	var tallies []string
	for _, c := range a.tallies {
		tallies = append(tallies, fmt.Sprintf("%s %d %d %v %d %d %v",
			c.name, c.before.exact, len(c.before.over), c.before.under, c.after.exact, len(c.after.over), c.after.under))
		for _, n := range []changedModelCount{c.before, c.after} {
			if got := n.exact + len(n.over) + len(n.under); got != study5FindingCount {
				t.Errorf("%s: a tally counts %d findings, want %d", c.name, got, study5FindingCount)
			}
		}
	}
	if !slices.Equal(tallies, wantTallies) {
		t.Errorf("the tallies:\n got %q\nwant %q", tallies, wantTallies)
	}
	wantOver := "G11 G14 G20 G36 G55 G57 G75 G77 G78 G81 G96 G99 G101 G108 G113 G116 G119 G120 G131"
	if got := strings.Join(a.tallies[len(a.tallies)-1].before.over, " "); got != wantOver {
		t.Errorf("after the amendment, overestimated findings:\n got %s\nwant %s", got, wantOver)
	}

	// Each row: id, level under the frozen model, level after the amendment,
	// arm 3 panel label, published panel label.
	wantDiffs := []string{
		"G19 narrow minimal minimal minimal",
		"G55 disruptive debilitating debilitating disruptive",
		"G92 disruptive narrow minimal narrow",
		"G96 disruptive debilitating debilitating disruptive",
		"G100 narrow minimal minimal minimal",
		"G104 debilitating disruptive debilitating debilitating",
		"G111 disruptive narrow minimal narrow",
		"G112 debilitating disruptive debilitating disruptive",
	}
	var diffs []string
	for _, d := range a.diffs {
		diffs = append(diffs, strings.Join([]string{d.id, rankWord[d.levelA], rankWord[d.levelBest], d.label, d.published}, " "))
	}
	if !slices.Equal(diffs, wantDiffs) {
		t.Errorf("the findings whose level differs from the frozen model:\n got %q\nwant %q", diffs, wantDiffs)
	}
	changedModelWant{"after the amendment, arm 3 panel labels", 58, 63, 0, 90, 121, 44.6, triple{0.0524, 0.2105, 0.2595}}.check(t, a.arm3, a.arm3N)

	// The figures that the fit record states outside its tables: the margin
	// of G96 and of G106 above the debilitating threshold, and the equal
	// scores of G104 and G109 in the changed model.
	norm := map[string]float64{}
	for _, row := range r.rows {
		norm[row.finding.ID] = study5Norm(row.scores.value(study5ScoreB))
	}
	for _, m := range a.moves {
		norm[m.id] = m.after
	}
	for _, c := range []struct {
		id   string
		want float64
	}{{"G96", 0.0052}, {"G106", 0.0048}} {
		if got := math.Round(10000*(norm[c.id]-a.main.t.debilitating)) / 10000; got != c.want {
			t.Errorf("%s is %.4f above the debilitating threshold, want %.4f", c.id, got, c.want)
		}
	}
	if norm["G104"] != norm["G109"] || math.Round(10000*norm["G104"])/10000 != 0.4667 {
		t.Errorf("G104 scores %.4f and G109 %.4f, want both 0.4667", norm["G104"], norm["G109"])
	}

	out := changedModelOutput(t, func() { printChangedModel(r) })
	for _, want := range []string{
		"=== Changed model after the amendment of 15 December 2026 ===",
		"  G96   frozen disruptive   amended debilitating Study 5 label debilitating published disruptive ",
		fmt.Sprintf("main set thresholds    exact %3d/%d  over   9  under   1  loss  10  LOO %6s  {0.1500, 0.3362, 0.4714}", 31, 41, study5NotAvailable),
		"  G106  0.4286 -> 0.4762",
		"  after the amendment  before exact 115  over  19  under   1  underestimated: G104",
		"  after the amendment  after  exact 110  over  25  under   0  underestimated: none",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not hold %q", want)
		}
	}
}

// TestChangedModelAmendedScalar holds each condition of the amendment: a
// finding takes the critical assumed vector only when all four conditions
// hold, and the public-data-exposure term applies only to a declared
// misconfiguration with no port, on the public unauthenticated tier, on a
// classification with a High confidentiality requirement.
func TestChangedModelAmendedScalar(t *testing.T) {
	port := study5Finding{ID: "P", Classification: study5ClassIdentity, ScannerSeverity: study5SeverityHigh}
	portFacts := changedModelFacts{Port: 3389, ExposureTier: impactBaseTierPublicUnauthenticated}
	const high, critical = 7.5 * 1.2, 9.1 * 1.2
	misconf := study5Finding{
		ID: "M", Classification: study5ClassMultiTenant, CVSSBase: 7.5,
		Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	}
	misconfFacts := changedModelFacts{Misconfiguration: true, ExposureTier: impactBaseTierPublicUnauthenticated}
	with := func(f study5Finding, edit func(*study5Finding)) study5Finding { edit(&f); return f }
	facts := func(f changedModelFacts, edit func(*changedModelFacts)) changedModelFacts { edit(&f); return f }
	for _, c := range []struct {
		name string
		f    study5Finding
		x    changedModelFacts
		want float64
	}{
		{"all four conditions", port, portFacts, critical},
		{"the severity medium", with(port, func(f *study5Finding) { f.ScannerSeverity = study5SeverityMedium }), portFacts, 5.3 * 1.2},
		{"no port", port, facts(portFacts, func(x *changedModelFacts) { x.Port = 0 }), high},
		{"a declared misconfiguration", port, facts(portFacts, func(x *changedModelFacts) { x.Misconfiguration = true }), high},
		{"no High confidentiality requirement", with(port, func(f *study5Finding) { f.Classification = study5ClassFedProc }), portFacts, 7.5},
		{"a CVSS score", with(port, func(f *study5Finding) { f.CVSSBase = 7.5; f.Vector = misconf.Vector }), portFacts, high},
		{"the term applies", misconf, misconfFacts, high + changedModelPublicDataTerm},
		{"the term, not a misconfiguration", misconf, facts(misconfFacts, func(x *changedModelFacts) { x.Misconfiguration = false }), high},
		{"the term, a port", misconf, facts(misconfFacts, func(x *changedModelFacts) { x.Port = 5432 }), high},
		{"the term, another tier", misconf, facts(misconfFacts, func(x *changedModelFacts) { x.ExposureTier = impactBaseTierPublicAuthenticated }), high},
		{"the term, no High confidentiality requirement", with(misconf, func(f *study5Finding) { f.Classification = study5ClassFedProc }), misconfFacts, 7.5},
	} {
		got, err := changedModelAmendedScalar(c.f, c.x)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if math.Abs(got-c.want) > 1e-9 {
			t.Errorf("%s: scalar %.4f, want %.4f", c.name, got, c.want)
		}
	}
	if _, err := changedModelAmendedScalar(study5Finding{ID: "U", Classification: "no such class"}, changedModelFacts{}); err == nil ||
		!strings.Contains(err.Error(), `finding U: unknown classification "no such class"`) {
		t.Errorf("an unknown classification: err = %v", err)
	}
	if _, err := changedModelAmendedScalar(misconf, facts(misconfFacts, func(x *changedModelFacts) { x.ExposureTier = "" })); err == nil ||
		!strings.Contains(err.Error(), `finding M: unknown exposure tier ""`) {
		t.Errorf("an absent exposure tier: err = %v", err)
	}
	// A finding with a CVSS score and no vector that parses takes no assumed
	// vector, so it is refused and does not take the critical vector.
	scored := with(port, func(f *study5Finding) { f.CVSSBase = 7.5 })
	if _, err := changedModelAmendedScalar(scored, portFacts); err == nil || !strings.Contains(err.Error(), "finding P: scored vector: ") {
		t.Errorf("a CVSS score and no vector: err = %v", err)
	}
}

// TestChangedModelAmendedFitsFailClosed holds the command to an error when
// the changed model after the amendment has no feasible thresholds on the
// main labeled set, and when it has none for the arm 3 panel labels.
func TestChangedModelAmendedFitsFailClosed(t *testing.T) {
	for _, c := range []struct {
		refuse int // the call of the fit that finds no thresholds, from 1
		want   string
	}{
		{4, "the fit of the changed model after the amendment on the main labeled set: no thresholds meet the zero-underestimate condition on 94 findings"},
		{5, "the fit of the changed model after the amendment to the arm 3 panel labels: no thresholds meet the zero-underestimate condition on 121 findings"},
	} {
		calls := 0
		fit := study5Fitter{zeroUnder: func(points []labeledPoint) study5Fit {
			calls++
			if calls == c.refuse {
				return study5Fit{loo: math.NaN()}
			}
			return study5At(points, lockedThresholds)
		}}
		r, err := changedModelFit(study5SheetDataDir, fit)
		if err == nil || err.Error() != c.want || r != nil {
			t.Errorf("fit call %d refused: result %v, err = %v, want no result and %q", c.refuse, r, err, c.want)
		}
	}
}

// TestChangedModelFailsClosed holds the changed-model command to an error and
// to no output when a finding of the main labeled set has no published
// label, when the arm 3 panel labels are absent, and when a fit has no
// thresholds that meet the zero-underestimate condition.
func TestChangedModelFailsClosed(t *testing.T) {
	copyData := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		study5CopyData(t, dir)
		b, err := os.ReadFile(filepath.Join(study5SheetDataDir, study5RatingsFile))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, study5RatingsFile), b, 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	// One published label removed: the adjudication file of the main labeled
	// set loses its first ruling, so that finding has no published label.
	dir := copyData(t)
	name := adjudicationFile(setGolden)
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	var rulings map[string]string
	if err := json.Unmarshal(b, &rulings); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(rulings))
	for id := range rulings {
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		t.Fatalf("%s holds no ruling", name)
	}
	slices.Sort(ids)
	delete(rulings, ids[0])
	writeStudy5JSON(t, dir, name, rulings)
	var runErr error
	out := changedModelOutput(t, func() { runErr = cmdChangedModel([]string{"-out", dir}) })
	if want := "no published label for " + ids[0]; runErr == nil || !strings.Contains(runErr.Error(), want) {
		t.Errorf("a removed published label: err = %v, want an error containing %q", runErr, want)
	}
	if out != "" {
		t.Errorf("a removed published label: the command printed %d bytes", len(out))
	}

	// The arm 3 panel labels absent.
	dir = copyData(t)
	if err := os.Remove(filepath.Join(dir, study5RatingsFile)); err != nil {
		t.Fatal(err)
	}
	out = changedModelOutput(t, func() { runErr = cmdChangedModel([]string{"-out", dir}) })
	if runErr == nil || !strings.Contains(runErr.Error(), "read the Study 5 panel labels: ") ||
		!strings.Contains(runErr.Error(), filepath.Join(dir, study5RatingsFile)) {
		t.Errorf("the arm 3 panel labels absent: err = %v, want the read error of %s", runErr, study5RatingsFile)
	}
	if out != "" {
		t.Errorf("the arm 3 panel labels absent: the command printed %d bytes", len(out))
	}

	// No feasible thresholds: a fit that finds none is refused.
	none := study5Fitter{zeroUnder: func([]labeledPoint) study5Fit { return study5Fit{loo: math.NaN()} }}
	var r *changedModelResult
	out = changedModelOutput(t, func() { r, runErr = changedModelFit(study5SheetDataDir, none) })
	if want := "the fit of score B on the main labeled set: no thresholds meet the zero-underestimate condition on 94 findings"; runErr == nil || runErr.Error() != want || r != nil {
		t.Errorf("no feasible thresholds: result %v, err = %v, want no result and %q", r, runErr, want)
	}
	if out != "" {
		t.Errorf("no feasible thresholds: printed %d bytes", len(out))
	}
}
