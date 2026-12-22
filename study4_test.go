package main

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
)

// study4TestData holds the findings of Part A, read once for the tests of
// this file.
var study4TestData struct {
	once     sync.Once
	findings []study4Finding
	err      error
}

// study4TestFindings returns the findings of Part A from the real data
// directory.
func study4TestFindings(t *testing.T) []study4Finding {
	t.Helper()
	study4TestData.once.Do(func() { study4TestData.findings, study4TestData.err = study4Load(fitDataDir) })
	if study4TestData.err != nil {
		t.Fatal(study4TestData.err)
	}
	if n := len(study4TestData.findings); n != study5FindingCount {
		t.Fatalf("%d findings, want %d", n, study5FindingCount)
	}
	return study4TestData.findings
}

// TestStudy4PositiveControls holds the three positive controls on the real
// data: the recomputed scores of both models equal the recorded scores, both
// models give the counts of the rows of Table 30 of the fit record without a
// KEV minimum rating, and the
// environmental score at Medium requirements equals the base score.
func TestStudy4PositiveControls(t *testing.T) {
	lines, err := study4Controls(study4TestFindings(t))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{
		"Positive control 1: on each of the 135 findings ",
		"the frozen model at 0.1095, 0.3083, 0.4924 gives 113 exact matches, 22 overestimates and 0 underestimates, " +
			"and the changed model after the changes at 0.1500, 0.3362, 0.4714 gives 115 exact matches, 19 overestimates and 1 underestimates",
		"for each of the 116 findings that have one.",
	} {
		if !strings.Contains(lines[i], want) {
			t.Errorf("positive control %d: %q holds no %q", i+1, lines[i], want)
		}
	}
}

// TestStudy4PositiveControlsRefuse holds each positive control failing
// closed: a recorded adjusted score moved by 0.01, a count moved by a label
// changed one level, and a vector whose base score is not the environmental
// score at Medium requirements.
func TestStudy4PositiveControlsRefuse(t *testing.T) {
	base := study4TestFindings(t)
	for _, c := range []struct {
		name, want string
		change     func(x []study4Finding)
	}{
		{"recorded score", "positive control 1: ", func(x []study4Finding) { x[60].f.Adjusted += 0.01 }},
		{"label", "positive control 2: ", func(x []study4Finding) { x[0].labels[study4Published] = (x[0].labels[study4Published] + 1) % 4 }},
		{"vector", "positive control 3: ", func(x []study4Finding) {
			for i := range x {
				if x[i].vector != nil && x[i].vector["S"] == "U" {
					x[i].vector = map[string]string{"AV": "L", "AC": "H", "PR": "H", "UI": "R", "S": "C", "C": "H", "I": "H", "A": "H"}
					return
				}
			}
		}},
	} {
		findings := slices.Clone(base)
		c.change(findings)
		if _, err := study4Controls(findings); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one that starts %q", c.name, err, c.want)
		}
	}
}

// TestStudy4Environmental holds the CVSS v3.1 environmental equation equal to
// scores computed by hand from section 7.3 of the specification. The rows
// hold a scope-changed vector, Low requirements and each exposure-tier row of
// Table 1 of the plan, and the first row is positive control 3 on one vector.
func TestStudy4Environmental(t *testing.T) {
	const (
		critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		xss      = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
	)
	for _, c := range []struct {
		vector, class, tier string
		want                float64
	}{
		{critical, "", impactBaseTierPublicUnauthenticated, 9.8},
		{xss, "", impactBaseTierPublicUnauthenticated, 6.1},
		{critical, study5ClassAncillary, impactBaseTierPublicUnauthenticated, 8.0},
		{critical, study5ClassIdentity, impactBaseTierPublicAuthenticated, 8.8},
		{xss, study5ClassBoundary, impactBaseTierPublicAuthenticated, 6.7},
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", study5ClassAncillary, impactBaseTierPublicUnauthenticated, 7.1},
		{"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", study5ClassSingleTenant, impactBaseTierInternalRoutable, 7.1},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", study5ClassNonFedProc, impactBaseTierRestrictedSegmented, 7.4},
		{"CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", study5ClassMultiTenant, impactBaseTierRestrictedSegmented, 8.4},
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", study5ClassAncillary, impactBaseTierRestrictedSegmented, 5.9},
	} {
		m, err := study5ParseVector(c.vector)
		if err != nil {
			t.Fatal(err)
		}
		req, ok := study4Table1[c.class]
		if c.class == "" {
			req, ok = study4MediumRequirements, true
		}
		mod, err := study4Modified(c.tier, m)
		if !ok || err != nil {
			t.Fatalf("%s %s: no requirements or %v", c.class, c.tier, err)
		}
		if got := study4Environmental(m, req, mod); math.Abs(got-c.want) > study4Tolerance {
			t.Errorf("%s, %q, %s: environmental score %.1f, want %.1f", c.vector, c.class, c.tier, got, c.want)
		}
	}
	if _, err := study4Modified("Nowhere", nil); err == nil {
		t.Error("an unknown exposure tier was accepted")
	}
}

// TestStudy4Table1 holds a High requirement in Table 1 where the frozen model
// marks the requirement High, and no High requirement elsewhere.
func TestStudy4Table1(t *testing.T) {
	if len(study4Table1) != len(study5Classes) {
		t.Fatalf("%d classifications in Table 1, want %d", len(study4Table1), len(study5Classes))
	}
	for name, c := range study5Classes {
		r := study4Table1[name]
		if (r.c == study4High) != c.confHigh || (r.i == study4High) != c.integHigh || (r.a == study4High) != c.availHigh {
			t.Errorf("%s: requirements %+v against the High marks %+v", name, r, c)
		}
	}
}

// TestStudy4Kendall holds tau-b on ordered, reversed, tied and constant data.
func TestStudy4Kendall(t *testing.T) {
	for _, c := range []struct {
		x, y []float64
		want float64
	}{
		{[]float64{1, 2, 3}, []float64{4, 5, 6}, 1},
		{[]float64{1, 2, 3}, []float64{6, 5, 4}, -1},
		{[]float64{1, 1, 2}, []float64{1, 2, 3}, 2 / math.Sqrt(6)},
	} {
		if got := study4Kendall(c.x, c.y); math.Abs(got-c.want) > 1e-12 {
			t.Errorf("tau-b of %v and %v is %.6f, want %.6f", c.x, c.y, got, c.want)
		}
	}
	if got := study4Kendall([]float64{1, 1}, []float64{1, 2}); !math.IsNaN(got) {
		t.Errorf("tau-b with a constant series is %v, want NaN", got)
	}
}

// study4TestSensitivityChangedArm3 is the row of the model and the rows of
// the seven classification offsets of the changed model after the changes
// against the panel labels of arm 3, from the first run.
var study4TestSensitivityChangedArm3 = []string{
	"none (the model) |  |  | none |  | 0 | 0 | 56 | 34 | 31 | 58 | 63 | 0 | 0.0524, 0.2105, 0.2595 | ",
	"classification Boundary Asset | +2.50 | 11 | zero | +0.000 | 0 | 3 | 53 | 34 | 34 | 59 | 62 | 0 | 0.0524, 0.2105, 0.2595 | yes",
	"classification Boundary Asset | +2.50 | 11 | half | +1.250 | 0 | 1 | 55 | 34 | 32 | 59 | 62 | 0 | 0.0524, 0.2105, 0.2595 | yes",
	"classification Boundary Asset | +2.50 | 11 | twice | +5.000 | 4 | 0 | 58 | 34 | 29 | 58 | 63 | 0 | 0.0524, 0.2105, 0.2595 | yes",
	"classification ID, Secrets & Control | +2.00 | 12 | zero | +0.000 | 0 | 6 | 51 | 34 | 36 | 57 | 64 | 0 | 0.0524, 0.2105, 0.2310 | yes",
	"classification ID, Secrets & Control | +2.00 | 12 | half | +1.000 | 0 | 2 | 55 | 34 | 32 | 58 | 63 | 0 | 0.0524, 0.2105, 0.2545 | yes",
	"classification ID, Secrets & Control | +2.00 | 12 | twice | +4.000 | 3 | 0 | 59 | 34 | 28 | 58 | 63 | 0 | 0.0524, 0.2105, 0.2595 | yes",
	"classification Multi-Tenant Federal Data Store | +2.00 | 23 | zero | +0.000 | 0 | 14 | 46 | 34 | 41 | 56 | 65 | 0 | 0.0524, 0.1690, 0.2595 | yes",
	"classification Multi-Tenant Federal Data Store | +2.00 | 23 | half | +1.000 | 0 | 3 | 53 | 34 | 34 | 57 | 64 | 0 | 0.0524, 0.1898, 0.2595 | yes",
	"classification Multi-Tenant Federal Data Store | +2.00 | 23 | twice | +4.000 | 5 | 0 | 60 | 34 | 27 | 59 | 62 | 0 | 0.0524, 0.2448, 0.2595 | yes",
	"classification Single-Tenant Federal Data Store | +1.00 | 12 | zero | +0.000 | 0 | 4 | 53 | 34 | 34 | 57 | 64 | 0 | 0.0524, 0.2105, 0.2357 | yes",
	"classification Single-Tenant Federal Data Store | +1.00 | 12 | half | +0.500 | 0 | 1 | 55 | 34 | 32 | 57 | 64 | 0 | 0.0524, 0.2105, 0.2488 | yes",
	"classification Single-Tenant Federal Data Store | +1.00 | 12 | twice | +2.000 | 3 | 0 | 59 | 34 | 28 | 58 | 63 | 0 | 0.0524, 0.2105, 0.2710 | yes",
	"classification Fed Processing | +0.00 | 18 | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | no: the size of the offset is 0",
	"classification Non-Fed Processing | -1.00 | 21 | zero | +0.000 | 4 | 0 | 54 | 36 | 31 | 58 | 63 | 0 | 0.0524, 0.2105, 0.2571 | yes",
	"classification Non-Fed Processing | -1.00 | 21 | half | -0.500 | 2 | 0 | 54 | 36 | 31 | 58 | 63 | 0 | 0.0524, 0.2105, 0.2595 | yes",
	"classification Non-Fed Processing | -1.00 | 21 | twice | -2.000 | 0 | 4 | 60 | 30 | 31 | 58 | 63 | 0 | 0.0524, 0.2105, 0.2571 | yes",
	"classification Ancillary | -2.00 | 24 | zero | +0.000 | 11 | 0 | 47 | 43 | 31 | 60 | 61 | 0 | 0.1452, 0.2105, 0.2595 | yes",
	"classification Ancillary | -2.00 | 24 | half | -1.000 | 7 | 0 | 51 | 39 | 31 | 57 | 64 | 0 | 0.1000, 0.2105, 0.2595 | yes",
	"classification Ancillary | -2.00 | 24 | twice | -4.000 | 0 | 10 | 61 | 27 | 33 | 59 | 62 | 0 | 0.0000, 0.2105, 0.2595 | yes",
}

// TestStudy4SensitivityFigures holds the sensitivity rows of the seven
// classification offsets of the changed model after the changes against the
// panel labels of arm 3 to the figures of the first run.
func TestStudy4SensitivityFigures(t *testing.T) {
	offsets, err := study4Offsets(study4Changed)
	if err != nil {
		t.Fatal(err)
	}
	s := study4SensitivityAnalysis(study4TestFindings(t), study4Changed, study4Arm3, offsets)
	if s.n != 121 || len(s.offsets) != 10 {
		t.Fatalf("%d findings and %d offsets, want 121 and 10", s.n, len(s.offsets))
	}
	got := []string{strings.Join(study4VariationCells("none (the model)", "", "", s.base, ""), " | ")}
	for _, r := range s.offsets[:len(study4ClassOrder)] {
		for _, cells := range study4OffsetRows(r) {
			got = append(got, strings.Join(cells, " | "))
		}
	}
	if !slices.Equal(got, study4TestSensitivityChangedArm3) {
		t.Errorf("the sensitivity rows are\n%s\nwant\n%s", study4TestQuote(got), study4TestQuote(study4TestSensitivityChangedArm3))
	}
}

// study4TestDerivedChanged is the derived-score figures of the changed model
// after the changes on each set of labels, from the first run. study4TestLOO
// is the leave-one-out figure of each row, which the run with the race
// detector does not compute.
var (
	study4TestDerivedChanged = []string{
		"1 0: n 116 exact 100 over 16 under 0 loss 16 thresholds 0.1500, 0.3362, 0.4648 tau n/a candidate false differs ",
		"1 0: n 116 exact 58 over 58 under 0 loss 70 thresholds 0.1452, 0.3048, 0.3048 tau 0.8247 candidate false differs G02 0>1 (0), G04 0>1 (0), G05 0>1 (0), G07 0>1 (0), G08 0>1 (0), G19 0>1 (0), G30 1>3 (1), G31 1>3 (1), G32 1>3 (1), G34 1>3 (1), G35 1>3 (1), G38 1>3 (1), G40 1>3 (1), G41 1>3 (1), G43 1>3 (1), G45 2>3 (2), G46 2>3 (2), G47 2>3 (2), G48 2>3 (2), G49 2>3 (2), G51 2>3 (2), G52 2>3 (2), G54 2>3 (2), G56 2>3 (2), G57 2>3 (1), G58 2>3 (2), G59 2>3 (2), G60 2>3 (2), G61 2>3 (2), G62 2>3 (2), G63 2>3 (2), G64 2>3 (2), G82 2>3 (2), G83 2>3 (2), G85 2>3 (2), G87 2>3 (2), G88 2>3 (2), G127 2>3 (2), G103 1>3 (1), G115 2>3 (2), G119 2>3 (1), G122 2>3 (2), G133 2>3 (2), G134 2>3 (2)",
		"1 0: n 116 exact 87 over 29 under 0 loss 29 thresholds 0.1452, 0.3405, 0.4310 tau 0.8516 candidate false differs G02 0>1 (0), G04 0>1 (0), G05 0>1 (0), G07 0>1 (0), G08 0>1 (0), G19 0>1 (0), G41 1>2 (1), G45 2>3 (2), G55 3>2 (2), G56 2>3 (2), G61 2>3 (2), G63 2>3 (2), G64 2>3 (2), G75 3>2 (2), G85 2>3 (2), G87 2>3 (2), G122 2>3 (2)",
		"1 1: n 103 exact 50 over 53 under 0 loss 77 thresholds 0.0524, 0.2105, 0.2595 tau n/a candidate false differs ",
		"1 1: n 103 exact 53 over 50 under 0 loss 84 thresholds 0.1286, 0.2071, 0.2452 tau 0.8276 candidate true differs G01 1>0 (0), G06 1>0 (0), G10 1>0 (0), G11 1>2 (0), G15 1>2 (0), G17 1>2 (0), G18 1>2 (1), G20 1>2 (1), G23 2>3 (0), G24 3>2 (0), G26 2>3 (0), G27 2>3 (0), G28 2>1 (0), G36 2>1 (1), G89 2>3 (1), G105 1>0 (0), G108 1>2 (0), G117 1>3 (0), G120 1>2 (0), G121 2>3 (0)",
		"1 1: n 103 exact 53 over 50 under 0 loss 84 thresholds 0.1286, 0.2071, 0.2452 tau 0.8473 candidate true differs G01 1>0 (0), G06 1>0 (0), G10 1>0 (0), G11 1>2 (0), G15 1>2 (0), G17 1>2 (0), G18 1>2 (1), G20 1>2 (1), G23 2>3 (0), G24 3>2 (0), G26 2>3 (0), G27 2>3 (0), G28 2>1 (0), G36 2>1 (1), G89 2>3 (1), G105 1>0 (0), G108 1>2 (0), G117 1>3 (0), G120 1>2 (0), G121 2>3 (0)",
	}
	study4TestLOO = []string{"83.6%", "48.3%", "72.4%", "44.7%", "47.6%", "47.6%"}
)

// TestStudy4DerivedFigures holds the derived-score figures of both forms for
// the changed model after the changes, on the published panel labels and on
// the panel labels of arm 3, to the figures of the first run.
func TestStudy4DerivedFigures(t *testing.T) {
	findings := study4TestFindings(t)
	fit := study5FitZeroUnder
	if raceDetector {
		fit = residualZeroUnder
	}
	var got, loo []string
	for labels := range study4LabelNames {
		d := study4DerivedAnalysis(findings, study4Changed, labels, fit)
		for _, f := range d.forms {
			var diffs []string
			for _, x := range f.diffs {
				diffs = append(diffs, fmt.Sprintf("%s %d>%d (%d)", x.id, x.model, x.form, x.label))
			}
			got = append(got, fmt.Sprintf("%d %d: n %d exact %d over %d under %d loss %d thresholds %s tau %s candidate %v differs %s",
				d.model, d.labels, d.n, f.fit.exact, f.fit.over, f.fit.under, f.fit.loss, residualTriple(f.fit.t), study4Tau(f.tau), f.candidate,
				strings.Join(diffs, ", ")))
			loo = append(loo, residualLOO(f.fit))
		}
	}
	if !slices.Equal(got, study4TestDerivedChanged) {
		t.Errorf("the derived-score figures are\n%s\nwant\n%s", study4TestQuote(got), study4TestQuote(study4TestDerivedChanged))
	}
	if !raceDetector && !slices.Equal(loo, study4TestLOO) {
		t.Errorf("the leave-one-out figures are\n%s\nwant\n%s", study4TestQuote(loo), study4TestQuote(study4TestLOO))
	}
	if got, want := study4NoVector(findings), []string{
		"G91", "G92", "G93", "G94", "G95", "G96", "G97", "G98", "G99", "G100", "G101", "G102", "G107", "G110", "G112", "G113", "G114", "G130", "G131",
	}; !slices.Equal(got, want) {
		t.Errorf("the findings with no vector are %v, want %v", got, want)
	}
}

// TestStudy4Command runs the command on the real data directory without the
// race detector, under which its fits take minutes, and refuses an unknown
// argument and a directory that holds no inputs.
func TestStudy4Command(t *testing.T) {
	if err := cmdStudy4A([]string{"-set", "golden"}); err == nil {
		t.Error("an unknown argument was accepted")
	}
	if err := cmdStudy4A([]string{flagOut, t.TempDir()}); err == nil {
		t.Error("a directory with no inputs was accepted")
	}
	if raceDetector {
		t.Log("race detector: the command is not run on the real data; the run without -race runs it")
		return
	}
	var err error
	out := captureStdout(t, func() { err = cmdStudy4A([]string{flagOut, fitDataDir}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Positive control 3: ", "\n## Analysis 1. ", "\n### Frozen model, published panel labels\n",
		"\n### Changed model after the changes, panel labels of arm 3 of Study 5\n", "\n## Analysis 2. ",
		"| Privileges Required Low | +0.00 | ", "no: the size of the offset is 0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output holds no %q", want)
		}
	}
}

// study4TestQuote formats lines as the elements of a Go string slice.
func study4TestQuote(lines []string) string {
	var b strings.Builder
	for _, l := range lines {
		fmt.Fprintf(&b, "\t%q,\n", l)
	}
	return b.String()
}
