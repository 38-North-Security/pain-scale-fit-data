package main

import (
	"encoding/json"
	"maps"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestStudy5HandScores holds scores A to F to values computed by hand.
//
// The base vectors of G45 and G126 and the assumed high vector share their
// impact metrics (C:H, I:N, A:N, scope unchanged), so their Impact sub score
// is the same: ISS = 1 - (1 - 0.56) = 0.56, Impact = 6.42 * 0.56 = 3.5952,
// and the base of C and F is 3.5952 * 10 / 6.1 = 5.893770491803279.
func TestStudy5HandScores(t *testing.T) {
	const impactHigh, scaledHigh = 3.5952, 5.893770491803279
	cases := []struct {
		f      study5Finding
		vector string
		want   study5Scores
	}{
		{
			// G45: Single-Tenant Federal Data Store (offset +1.0), CVSS 7.5.
			// B = 7.5 + 1.0 * 7.5 / 10 = 8.25. A also adds the exposure tier
			// (-1.5) and the PR:N and UI:N offsets (+0.5 each): 7.75.
			// D = 3.5952 + 1.0 * 0.35952 = 3.95472.
			// C = 5.893770491803279 + 1.0 * 0.5893770491803279 = 6.483147540983607.
			// E = 7.5, F = 5.893770491803279.
			f: study5Finding{
				ID: "G45", Classification: "Single-Tenant Federal Data Store", CVSSBase: 7.5,
				Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", Adjusted: 7.75,
			},
			vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			want:   study5Scores{a: 7.75, b: 8.25, c: 6.483147540983607, d: 3.95472, e: 7.5, f: scaledHigh},
		},
		{
			// G126: Multi-Tenant Federal Data Store (offset +2.0, confidentiality
			// High), CVSS 4.9, a declared cross-tenant read (+5.0).
			// B = 4.9 + 2.0 * 0.49 + 5.0 = 10.88, equal to A: its tier offset is
			// 0 and its PR:H (-0.5) and UI:N (+0.5) offsets cancel.
			// D = 3.5952 + 2.0 * 0.35952 + 5.0 = 9.31424.
			// C = 5.893770491803279 + 2.0 * 0.5893770491803279 + 5.0 = 12.072524590163935.
			// E = 4.9, F = 5.893770491803279.
			f: study5Finding{
				ID: "G126", Classification: "Multi-Tenant Federal Data Store", CVSSBase: 4.9,
				Vector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N", CrossTenantAccess: true, Adjusted: 10.88,
			},
			vector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N",
			want:   study5Scores{a: 10.88, b: 10.88, c: 12.072524590163935, d: 9.31424, e: 4.9, f: scaledHigh},
		},
		{
			// G91: no CVSS score and no vector, scanner severity high, so the
			// scored vector is the assumed high vector. Its base is
			// roundup(3.5952 + 8.22 * 0.85 * 0.77 * 0.85 * 0.85) =
			// roundup(3.5952 + 3.887042775) = 7.5. Fed Processing has offset 0.
			// B = E = 7.5, D = 3.5952, C = F = 5.893770491803279. A = 9.0625
			// also adds the tier (0.75 * 0.75) and PR:N and UI:N (+1.0).
			f: study5Finding{
				ID: "G91", Classification: "Fed Processing", ScannerSeverity: "high", Adjusted: 9.0625,
			},
			vector: study5AssumedHigh,
			want:   study5Scores{a: 9.0625, b: 7.5, c: scaledHigh, d: impactHigh, e: 7.5, f: scaledHigh},
		},
		{
			// An Ancillary finding (offset -2.0) of severity medium. The assumed
			// medium vector has C:L: ISS = 0.22, Impact = 6.42 * 0.22 = 1.4124,
			// base = roundup(1.4124 + 3.887042775) = 5.3. A negative offset is
			// added unscaled: B = 5.3 - 2.0 = 3.3, D = 1.4124 - 2.0 = -0.5876,
			// C = 1.4124 * 10 / 6.1 - 2.0 = 2.315409836065574 - 2.0.
			// E = 5.3, F = 2.315409836065574.
			f: study5Finding{
				ID: "X1", Classification: "Ancillary", ScannerSeverity: "MEDIUM", Adjusted: 1,
			},
			vector: study5AssumedMedium,
			want:   study5Scores{a: 1, b: 3.3, c: 0.315409836065574, d: -0.5876, e: 5.3, f: 2.315409836065574},
		},
	}
	for _, tc := range cases {
		if got := study5ScoredVector(tc.f); got != tc.vector {
			t.Errorf("%s: scored vector %q, want %q", tc.f.ID, got, tc.vector)
		}
		got, err := study5Score(tc.f)
		if err != nil {
			t.Fatalf("%s: %v", tc.f.ID, err)
		}
		for _, name := range []string{"A", "B", "C", "D", "E", "F"} {
			if g, w := got.value(name), tc.want.value(name); math.Abs(g-w) > 1e-9 {
				t.Errorf("%s: score %s = %v, want %v", tc.f.ID, name, g, w)
			}
		}
	}
	if n := study5Norm(-0.5876); n != 0 {
		t.Errorf("a negative scalar normalizes to %v, want 0", n)
	}
}

// writeStudy5JSON writes v as JSON to the file name in dir.
func writeStudy5JSON(t *testing.T, dir, name string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestStudy5PanelLabelSplit: a level that three of four raters choose is the
// label, and a finding with no such level has none. X1 is a 2-2 split and X4
// a 2-1-1 split. Both are counted, listed and left out of the fit, and only
// X1 counts as a 2-2 split.
func TestStudy5PanelLabelSplit(t *testing.T) {
	dir := t.TempDir()
	writeStudy5JSON(t, dir, "study5_ratings.json", map[string]map[string]string{
		"3pao":    {"X1": "narrow", "X2": "disruptive", "X3": "minimal", "X4": "narrow"},
		"mission": {"X1": "narrow", "X2": "disruptive", "X3": "minimal", "X4": "narrow"},
		"redteam": {"X1": "disruptive", "X2": "disruptive", "X3": "minimal", "X4": "minimal"},
		"pmo":     {"X1": "disruptive", "X2": "debilitating", "X3": "minimal", "X4": "disruptive"},
	})
	ids := []string{"X1", "X2", "X3", "X4"}
	labels, err := readStudy5Labels(dir, study5RatingsFile, ids)
	if err != nil {
		t.Fatal(err)
	}
	rows := make([]study5Row, 0, len(ids))
	for _, id := range ids {
		rows = append(rows, study5Row{finding: study5Finding{ID: id, Classification: "Ancillary"}, label: labels[id]})
	}

	split, twoTwo := study5Splits(rows)
	if strings.Join(split, ",") != "X1,X4" || twoTwo != 1 {
		t.Fatalf("splits = %v with %d 2-2, want [X1 X4] with one 2-2", split, twoTwo)
	}
	if got := labels["X2"].rank; got != wordRank[wordDisruptive] {
		t.Errorf("X2 (3-1) label rank = %d, want disruptive", got)
	}
	points := study5Points(rows, "B")
	if len(points) != 2 || points[0].id != "X2" || points[1].id != "X3" {
		t.Errorf("fit points = %+v, want X2 and X3 only", points)
	}
}

// TestStudy5RequirementLimit: under C-R and D-R a finding whose
// classification has no High requirement is not predicted above disruptive,
// and a finding with one High requirement is predicted as under C and D.
func TestStudy5RequirementLimit(t *testing.T) {
	// A raw score of 15 normalizes to 15 / 21 = 0.714, above the frozen
	// debilitating threshold of 0.4924.
	row := func(class string) study5Row {
		return study5Row{
			finding: study5Finding{ID: class, Classification: class},
			scores:  study5Scores{c: 15, d: 15},
			label:   study5Label{rank: wordRank[wordDisruptive]},
		}
	}
	none := row("Non-Fed Processing") // low, moderate, moderate
	high := row("Fed Processing")     // moderate, high, moderate
	tr := lockedThresholds
	for _, name := range []string{"C-R", "D-R"} {
		if got := tr.predict(study5Point(none, name)); got != wordRank[wordDisruptive] {
			t.Errorf("%s, no High requirement: predicted %s, want disruptive", name, rankWord[got])
		}
		if got := tr.predict(study5Point(high, name)); got != wordRank[wordDebilitating] {
			t.Errorf("%s, a High requirement: predicted %s, want debilitating", name, rankWord[got])
		}
	}
	if got := tr.predict(study5Point(none, "C")); got != wordRank[wordDebilitating] {
		t.Errorf("C, no limit: predicted %s, want debilitating", rankWord[got])
	}
	// The limit reaches the loss and the underestimate count the fit reads.
	limited := []labeledPoint{study5Point(none, "C-R")}
	if loss, _ := score(limited, tr); loss != 0 {
		t.Errorf("C-R loss = %d, want 0", loss)
	}
	limited[0].rank = wordRank[wordDebilitating]
	if n := underCalls(limited, tr); n != 1 {
		t.Errorf("C-R underestimates of a limited debilitating label = %d, want 1", n)
	}
}

// TestStudy5NoFitUnderTheLimit: a finding with no High requirement that the
// panel labels debilitating leaves C-R with no zero-underestimate fit. The
// study names that finding, and the score is not a candidate.
func TestStudy5NoFitUnderTheLimit(t *testing.T) {
	row := func(id, class string, c float64, rank int) study5Row {
		return study5Row{finding: study5Finding{ID: id, Classification: class}, scores: study5Scores{c: c}, label: study5Label{rank: rank}}
	}
	rows := []study5Row{
		row("N1", "Ancillary", 15, 3),
		row("H1", "ID, Secrets & Control", 15, 3),
		row("L1", "Ancillary", 2, 0),
	}
	if !study5FitZeroUnder(study5Points(rows, "C")).feasible {
		t.Fatal("C without the limit: no fit, want a fit")
	}
	points := study5Points(rows, "C-R")
	fit := study5FitZeroUnder(points)
	if fit.feasible {
		t.Errorf("C-R: fit %+v, want no fit", fit)
	}
	if ids := study5NoFitIDs(points); strings.Join(ids, ",") != "N1" {
		t.Errorf("C-R: findings that prevent the fit = %v, want [N1]", ids)
	}
	if study5Candidate(study5Fit{feasible: true, exact: 0, loss: 100}, fit) {
		t.Error("C-R with no fit is a candidate, want not a candidate")
	}
}

// TestStudy5LeaveOneOutReadsTheLimit: the leave-one-out figures predict a
// held-out point through the limit. P4 is labeled disruptive above every
// cut, so it is predicted correctly when it is held out only when limited.
func TestStudy5LeaveOneOutReadsTheLimit(t *testing.T) {
	points := func(limited bool) []labeledPoint {
		return []labeledPoint{
			{id: "P1", norm: 0.1, rank: 0},
			{id: "P2", norm: 0.25, rank: 1},
			{id: "P3", norm: 0.5, rank: 2},
			{id: "P4", norm: 0.9, rank: 2, limited: limited},
		}
	}
	if with, without := loocv(points(true)), loocv(points(false)); with <= without {
		t.Errorf("leave-one-out with underestimates: limited %v, unlimited %v, want limited higher", with, without)
	}
	if with, without := loocvConstrained(points(true)), loocvConstrained(points(false)); with <= without {
		t.Errorf("leave-one-out with no underestimate: limited %v, unlimited %v, want limited higher", with, without)
	}
}

// TestStudy5ReportConstrainedNoFit: the zero-under-call report prints that no
// compliant triple exists, not a loss of the largest int.
func TestStudy5ReportConstrainedNoFit(t *testing.T) {
	points := []labeledPoint{{id: "N1", norm: 0.7, rank: 3, limited: true}, {id: "L1", norm: 0.1, rank: 0}}
	out := captureStdout(t, func() { reportConstrained(points) })
	if strings.Contains(out, strconv.Itoa(math.MaxInt)) || !strings.Contains(out, "No compliant triple") {
		t.Errorf("report = %q, want the no-compliant-triple line and no largest int", out)
	}
}

// TestStudy5Verdict: a score is a candidate when its exact matches are at
// least those of score A and its ordinal loss is no greater.
func TestStudy5Verdict(t *testing.T) {
	a := study5Fit{feasible: true, exact: 100, loss: 40}
	cases := []struct {
		name string
		s    study5Fit
		want bool
	}{
		{"meets both", study5Fit{feasible: true, exact: 100, loss: 40}, true},
		{"fewer exact matches", study5Fit{feasible: true, exact: 99, loss: 30}, false},
		{"greater ordinal loss", study5Fit{feasible: true, exact: 105, loss: 41}, false},
		{"no zero-underestimate fit", study5Fit{exact: 135, loss: 0}, false},
	}
	for _, tc := range cases {
		if got := study5Candidate(a, tc.s); got != tc.want {
			t.Errorf("%s: candidate = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestStudy5MostExact pins the choice of the score with the most exact
// matches: only B, C, D, C-R and D-R, a score with no fit skipped, the most
// exact matches first, then the lower ordinal loss, then the order of the
// plan.
func TestStudy5MostExact(t *testing.T) {
	fit := func(exact, loss int) study5Fit { return study5Fit{feasible: true, exact: exact, loss: loss} }
	cases := []struct {
		name string
		fits map[string]study5Fit
		want string
	}{
		{"most exact matches", map[string]study5Fit{"B": fit(10, 5), "C": fit(11, 9)}, "C"},
		{"lower loss breaks a tie", map[string]study5Fit{"B": fit(10, 5), "C": fit(10, 4)}, "C"},
		{"plan order breaks a full tie", map[string]study5Fit{"B": fit(10, 4), "C": fit(10, 4), "D-R": fit(10, 4)}, "B"},
		{"A, E and F are not chosen", map[string]study5Fit{"A": fit(200, 0), "E": fit(50, 0), "F": fit(50, 0), "D": fit(10, 4)}, "D"},
		{"a score with no fit is skipped", map[string]study5Fit{"C-R": {exact: 999}, "B": fit(10, 4)}, "B"},
		{"no score has a fit", map[string]study5Fit{"A": fit(10, 4)}, ""},
	}
	for _, tc := range cases {
		if got := study5MostExact(tc.fits); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestStudy5DifferencesIncludeUnlabeled: the table of differing levels
// includes a finding with no Study 5 panel label and states "none" for it.
func TestStudy5DifferencesIncludeUnlabeled(t *testing.T) {
	tr := triple{narrow: 0.1, disruptive: 0.3, debilitating: 0.45}
	fits := map[string]study5Fit{"A": {feasible: true, t: tr}, "C": {feasible: true, t: tr}}
	rows := []study5Row{
		// norm 0.5 under A (debilitating) and 0 under C (minimal).
		{finding: study5Finding{ID: "Z1"}, scores: study5Scores{a: 10.5}, label: study5Label{rank: -1}, published: 1},
		// the same level under both scores, so not in the table.
		{finding: study5Finding{ID: "S1"}, scores: study5Scores{a: 10.5, c: 10.5}, label: study5Label{rank: 2}, published: 2},
	}
	d := study5Differences(rows, fits, "C")
	if len(d) != 1 || d[0].id != "Z1" || d[0].label != "none" || d[0].published != wordNarrow ||
		d[0].levelA != 3 || d[0].levelBest != 0 {
		t.Errorf("differences = %+v, want Z1 only, labeled none, published narrow, debilitating against minimal", d)
	}
}

// TestStudy5RatingsFailClosed: the Study 5 ratings are refused, with a
// message that names the file, the rater, the id or the word, when the file
// is absent, a rater has no label for an id, the panel is not four raters or
// not the four published raters, an id is not one of the findings, or a word
// is unknown.
func TestStudy5RatingsFailClosed(t *testing.T) {
	ids := []string{"X1", "X2"}
	full := map[string]string{"X1": "narrow", "X2": "narrow"}
	extra := map[string]string{"X1": "narrow", "X2": "narrow", "Z9": "narrow"}
	cases := []struct {
		name    string
		ratings map[string]map[string]string // nil: no file
		want    string
	}{
		{"absent file", nil, "study5_ratings.json"},
		{"missing id", map[string]map[string]string{"3pao": full, "mission": full, "redteam": full, "pmo": {"X1": "narrow"}}, `rater "pmo" has no label for X2`},
		{"three raters", map[string]map[string]string{"3pao": full, "mission": full, "redteam": full}, "3 raters"},
		{"unknown rater", map[string]map[string]string{"3pao": full, "mission": full, "redteam": full, "other": full}, `rater "other" is not one of`},
		{"unknown id", map[string]map[string]string{"3pao": full, "mission": full, "redteam": extra, "pmo": full}, `rater "redteam" labels Z9`},
		{"unknown word", map[string]map[string]string{"3pao": full, "mission": full, "redteam": full, "pmo": {"X1": "narrow", "X2": "severe"}}, `unknown word "severe" for X2`},
	}
	for _, tc := range cases {
		dir := t.TempDir()
		if tc.ratings != nil {
			writeStudy5JSON(t, dir, "study5_ratings.json", tc.ratings)
		}
		if _, err := readStudy5Labels(dir, study5RatingsFile, ids); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want an error containing %q", tc.name, err, tc.want)
		}
	}
}

// TestStudy5PublishedLabelsRefuseProvisional: a published set whose ratings
// tie on a finding and whose adjudication file is absent has no published
// label for that finding, and the study refuses it.
func TestStudy5PublishedLabelsRefuseProvisional(t *testing.T) {
	dir := t.TempDir()
	writeStudy5JSON(t, dir, "golden_vectors.json", []fitVector{{ID: "X1", Normalized: 0.05}, {ID: "X2", Normalized: 0.1}})
	writeStudy5JSON(t, dir, "golden_ratings.json", map[string]map[string]string{
		"3pao": {"X1": "narrow", "X2": "minimal"}, "mission": {"X1": "narrow", "X2": "minimal"},
		"redteam": {"X1": "disruptive", "X2": "minimal"}, "pmo": {"X1": "disruptive", "X2": "minimal"},
	})
	if _, err := study5PublishedSet(dir, setGolden); err == nil || !strings.Contains(err.Error(), "no published label for X1") {
		t.Errorf("tie with no adjudication: err = %v, want an error that names X1", err)
	}
	writeStudy5JSON(t, dir, "adjudication.json", map[string]string{"X1": "narrow"})
	points, err := study5PublishedSet(dir, setGolden)
	if err != nil || len(points) != 2 || points[0].rank != wordRank[wordNarrow] {
		t.Errorf("tie with an adjudication: points %+v, err %v, want X1 narrow", points, err)
	}
}

// TestStudy5DuplicateIDRefused: an id in two labeled sets is refused.
func TestStudy5DuplicateIDRefused(t *testing.T) {
	dir := t.TempDir()
	writeStudy5JSON(t, dir, "golden_vectors.json", []study5Finding{{ID: "X1"}})
	writeStudy5JSON(t, dir, "exposure_vectors.json", []study5Finding{{ID: "X1"}})
	writeStudy5JSON(t, dir, "non_host_vectors.json", []study5Finding{})
	writeStudy5JSON(t, dir, "probe_vectors.json", []study5Finding{})
	if _, err := readStudy5Findings(dir); err == nil || !strings.Contains(err.Error(), "finding X1 is in both") {
		t.Errorf("duplicate id: err = %v, want an error that names X1", err)
	}
}

// TestStudy5FindingsCarryTheirSet checks, on the repository data, that the
// scoring reader records on each finding the set it was read from. The set
// names and counts are literals, so a reader that tags no set, or the wrong
// one, fails here.
func TestStudy5FindingsCarryTheirSet(t *testing.T) {
	findings, err := readStudy5Findings(study5SheetDataDir)
	if err != nil {
		t.Fatalf("read the labeled sets from %s: %v", study5SheetDataDir, err)
	}
	got := map[string]int{}
	for _, f := range findings {
		got[f.set]++
	}
	want := map[string]int{"golden": 94, "exposure": 12, "non_host": 22, "probe": 7}
	if !maps.Equal(got, want) {
		t.Errorf("findings per set = %v, want %v", got, want)
	}
}
