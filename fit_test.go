package main

import (
	"bytes"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// captureStdout runs fn with os.Stdout redirected to a pipe and returns
// everything it wrote.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	fn()
	if err := w.Close(); err != nil {
		t.Fatalf("closing pipe writer: %v", err)
	}
	os.Stdout = old
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("reading pipe: %v", err)
	}
	return buf.String()
}

// TestHasFlag: the -constrained switch is recognized among the args and not
// confused by unrelated flags.
func TestHasFlag(t *testing.T) {
	if !hasFlag([]string{"-out", "x", "-constrained"}, "-constrained") {
		t.Fatal("-constrained not found")
	}
	if hasFlag([]string{"-out", "x"}, "-constrained") {
		t.Fatal("false positive for a missing flag")
	}
}

// TestThresholdIntervalPreservesTheMinimumLoss: for a cleanly separable set,
// every threshold's identifiable interval must contain the fitted cut, and
// both interval ends must reproduce the minimum ordinal loss — the fit
// resolves a range, not a point.
func TestThresholdIntervalPreservesTheMinimumLoss(t *testing.T) {
	points := []labeledPoint{
		{id: "A", norm: 0.10, rank: 0},
		{id: "B", norm: 0.30, rank: 1},
		{id: "C", norm: 0.50, rank: 2},
		{id: "D", norm: 0.80, rank: 3},
	}
	best, minOrd := fitBest(points)
	cuts := []float64{best.narrow, best.disruptive, best.debilitating}
	for w := 0; w < 3; w++ {
		lo, hi := thresholdInterval(points, best, w, minOrd)
		if math.IsNaN(lo) || math.IsNaN(hi) {
			t.Fatalf("threshold %d: interval [%v,%v] is empty", w, lo, hi)
		}
		if lo > cuts[w] || hi < cuts[w] {
			t.Fatalf("threshold %d: interval [%.4f,%.4f] does not contain the fitted cut %.4f", w, lo, hi, cuts[w])
		}
		two := best
		switch w {
		case 0:
			two.narrow = lo
		case 1:
			two.disruptive = lo
		case 2:
			two.debilitating = hi
		}
		if ord, _ := score(points, two); ord != minOrd {
			t.Fatalf("threshold %d: an interval end moves the loss to %d, want %d", w, ord, minOrd)
		}
	}
}

// TestLOOCV: leave-one-out on a cleanly separable set whose bands each carry
// a redundant point predicts every held-out point exactly. The redundancy is
// load-bearing: a lone point in an interior band fails LOO by construction —
// removing it lets the margin tie-break collapse the band onto the widest
// adjacent gap; and a lone extreme fails because the sentinel cut may sit
// just inside it. A set too small to refit is n/a.
func TestLOOCV(t *testing.T) {
	clean := []labeledPoint{
		{id: "A1", norm: 0.05, rank: 0},
		{id: "A2", norm: 0.10, rank: 0},
		{id: "B1", norm: 0.30, rank: 1},
		{id: "B2", norm: 0.35, rank: 1},
		{id: "C1", norm: 0.50, rank: 2},
		{id: "C2", norm: 0.55, rank: 2},
		{id: "D1", norm: 0.80, rank: 3},
		{id: "D2", norm: 0.85, rank: 3},
	}
	if got := loocv(clean); got != 1 {
		t.Fatalf("loocv = %v, want 1 on a redundant clean set", got)
	}
	if got := loocv(clean[:2:2]); !math.IsNaN(got) {
		t.Fatalf("loocv on 2 points = %v, want NaN", got)
	}
}

// TestKappaLabel: the agreement bands are pinned, including the n/a case.
func TestKappaLabel(t *testing.T) {
	cases := map[float64]string{
		math.NaN(): "n/a",
		0.1:        "slight",
		0.3:        "fair",
		0.5:        "moderate",
		0.7:        "substantial",
		0.9:        "almost perfect",
	}
	for k, want := range cases {
		if got := kappaLabel(k); got != want {
			t.Fatalf("kappaLabel(%v) = %q, want %q", k, got, want)
		}
	}
}

// TestReportFit: the fit report says the triple in both units, the flat-loss
// intervals, the LOOCV, the placeholder comparison, and — when present — the
// provisional labels and the misclassified list.
func TestReportFit(t *testing.T) {
	points := []labeledPoint{
		{id: "A", title: "low", norm: 0.10, rank: 0},
		{id: "B", title: "mid", norm: 0.45, rank: 2},
		{id: "HI", title: "high-scalar, low label", norm: 0.30, rank: 3},
		{id: "P", title: "provisional", norm: 0.60, rank: 1, provisional: true},
	}
	best, minOrd := fitBest(points)
	ratings := map[string]map[string]string{"r1": {}, "r2": {}}
	out := captureStdout(t, func() { reportFit(points, best, minOrd, 0.5, ratings, []string{"P"}) })
	for _, want := range []string{
		"=== PAIN word-threshold fit ===",
		"Fitted triple (normalized 0..1",
		"Identifiable interval per threshold",
		"LOOCV exact-match accuracy",
		"Placeholder triple",
		"PROVISIONAL labels",
		"Misclassified",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output %q missing %q", out, want)
		}
	}
}

// TestCmdFitMissingFilesErrors: a fit with no vectors on disk fails with the
// read error, not an empty report.
func TestCmdFitMissingFilesErrors(t *testing.T) {
	if err := cmdFit([]string{"-out", t.TempDir(), "-set", "probe"}); err == nil {
		t.Fatal("expected an error when the vectors file is missing")
	}
}

// TestCmdFitEndToEndOnASmallSet: fit runs offline against a tiny hand-written
// set — two unanimous raters over three points — and completes, printing the
// report. The committed golden set is only exercised by the acceptance tests;
// this pins the file-joining and report path.
func TestCmdFitEndToEndOnASmallSet(t *testing.T) {
	dir := t.TempDir()
	vectors := "[{\"id\":\"A\",\"band\":\"floor\",\"title\":\"t a\",\"adjusted\":1.0,\"normalized\":0.10}," +
		"{\"id\":\"B\",\"band\":\"mid\",\"title\":\"t b\",\"adjusted\":5.0,\"normalized\":0.50}," +
		"{\"id\":\"C\",\"band\":\"top\",\"title\":\"t c\",\"adjusted\":9.0,\"normalized\":0.90}]\n"
	ratings := "{\"r1\":{\"A\":\"minimal\",\"B\":\"disruptive\",\"C\":\"debilitating\"}," +
		"\"r2\":{\"A\":\"minimal\",\"B\":\"disruptive\",\"C\":\"debilitating\"}}\n"
	for path, content := range map[string]string{
		"probe_vectors.json": vectors,
		"probe_ratings.json": ratings,
	} {
		if err := os.WriteFile(filepath.Join(dir, path), []byte(content), 0o600); err != nil {
			t.Fatalf("writing %s: %v", path, err)
		}
	}
	out := captureStdout(t, func() {
		if err := cmdFit([]string{"-out", dir, "-set", "probe"}); err != nil {
			t.Errorf("cmdFit: %v", err)
		}
	})
	if !strings.Contains(out, "labeled findings: 3") || !strings.Contains(out, "raters: 2") {
		t.Fatalf("report = %q, want the joined set's counts", out)
	}
	if !strings.Contains(out, "Fleiss kappa: 1.000 (almost perfect)") {
		t.Fatalf("report = %q, want unanimous agreement", out)
	}
}

// --- The remaining decision crumbs of the fit path ---

// TestReadRatingsRejectsTooFewRatersAndBadJSON: a calibration needs at least
// two raters; a malformed sheet is a parse error, not an empty consensus.
func TestReadRatingsRejectsTooFewRatersAndBadJSON(t *testing.T) {
	dir := t.TempDir()
	oneRater := filepath.Join(dir, "one.json")
	if err := os.WriteFile(oneRater, []byte(`{"r1":{"A":"minimal"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRatings(oneRater); err == nil || !strings.Contains(err.Error(), ">=2 raters") {
		t.Fatalf("err=%v, want the rater-count refusal", err)
	}

	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRatings(bad); err == nil || !strings.Contains(err.Error(), "parse golden_ratings.json") {
		t.Fatalf("err=%v, want the parse error", err)
	}
}

// TestReadFitVectorsRejectsBadJSON: a malformed answer key fails loudly.
func TestReadFitVectorsRejectsBadJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe_vectors.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readFitVectors(path); err == nil || !strings.Contains(err.Error(), "parse vectors") {
		t.Fatalf("err=%v, want the parse error", err)
	}
}

// TestSetNameDefaultsAndRefuses: no -set means golden, every known name
// passes through, and an unknown name is refused by name.
func TestSetNameDefaultsAndRefuses(t *testing.T) {
	if got, err := setName(nil); err != nil || got != setGolden {
		t.Fatalf("setName(nil) = %q, %v; want golden", got, err)
	}
	for _, set := range []string{setGolden, setExposure, setNonHost, setProbe} {
		if got, err := setName([]string{"-set", set}); err != nil || got != set {
			t.Fatalf("setName(%s) = %q, %v", set, got, err)
		}
	}
	if _, err := setName([]string{"-set", "nope"}); err == nil || !strings.Contains(err.Error(), "unknown vector set") {
		t.Fatalf("err=%v, want the unknown-set refusal", err)
	}
}

// TestReadAdjudicationToleratesMissingAndMalformed: the override file is
// optional by design — absent or malformed both read as "no overrides" and
// leave every tie provisional rather than failing the fit.
func TestReadAdjudicationToleratesMissingAndMalformed(t *testing.T) {
	if got := readAdjudication(filepath.Join(t.TempDir(), "absent.json")); len(got) != 0 {
		t.Fatalf("a missing adjudication read as %v, want an empty map", got)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readAdjudication(bad); len(got) != 0 {
		t.Fatalf("a malformed adjudication read as %v, want an empty map", got)
	}
}

// TestClamp01: the sentinels never escape [0,1].
func TestClamp01(t *testing.T) {
	if got := clamp01(-0.5); got != 0 {
		t.Fatalf("clamp01(-0.5) = %v", got)
	}
	if got := clamp01(1.5); got != 1 {
		t.Fatalf("clamp01(1.5) = %v", got)
	}
}

// TestBuildConsensusDecisionPaths: a rater missing a label, an unknown word,
// and a bad adjudication word each fail loudly; a valid adjudication override
// wins over the rater vote and un-flags provisionality.
func TestBuildConsensusDecisionPaths(t *testing.T) {
	mkVectors := func() []fitVector {
		return []fitVector{{ID: "A", Title: "t", Normalized: 0.1}}
	}
	raters := map[string]map[string]string{
		"r1": {"A": "minimal"},
		"r2": {"A": "minimal"},
	}

	if _, _, _, err := buildConsensus(mkVectors(), map[string]map[string]string{"r1": {}, "r2": {}}, nil); err == nil || !strings.Contains(err.Error(), "missing label") {
		t.Fatalf("err=%v, want the missing-label refusal", err)
	}
	if _, _, _, err := buildConsensus(mkVectors(), map[string]map[string]string{"r1": {"A": "huge"}, "r2": {"A": "minimal"}}, nil); err == nil || !strings.Contains(err.Error(), "bad word") {
		t.Fatalf("err=%v, want the bad-word refusal", err)
	}
	if _, _, _, err := buildConsensus(mkVectors(), raters, map[string]string{"A": "astronomical"}); err == nil || !strings.Contains(err.Error(), "adjudication: bad word") {
		t.Fatalf("err=%v, want the adjudication-word refusal", err)
	}

	// A 2-rater split (1-1) is provisional; the override resolves it.
	raters["r2"] = map[string]string{"A": "narrow"}
	points, _, provisional, err := buildConsensus(mkVectors(), raters, nil)
	if err != nil || len(provisional) != 1 || points[0].rank != 0 {
		t.Fatalf("tie: points=%v provisional=%v err=%v", points, provisional, err)
	}
	points, _, provisional, err = buildConsensus(mkVectors(), raters, map[string]string{"A": "debilitating"})
	if err != nil || len(provisional) != 0 || points[0].rank != 3 {
		t.Fatalf("override: points=%v provisional=%v err=%v", points, provisional, err)
	}
}

// TestOutDirFallsBackWhenTrailingFlagHasNoValue: "-out" as the last argument
// selects no directory; the default "." must win rather than panic.
func TestOutDirFallsBackWhenTrailingFlagHasNoValue(t *testing.T) {
	if got := outDir([]string{"-out"}); got != "." {
		t.Fatalf("outDir = %q, want the default", got)
	}
}

// TestCmdFitConstrainedRunsTheU7Verdict: the -constrained switch adds the
// zero-under-call verdict block to the same fit run.
func TestCmdFitConstrainedRunsTheU7Verdict(t *testing.T) {
	dir := t.TempDir()
	vectors := "[{\"id\":\"A\",\"band\":\"floor\",\"title\":\"t a\",\"adjusted\":1.0,\"normalized\":0.10}," +
		"{\"id\":\"B\",\"band\":\"mid\",\"title\":\"t b\",\"adjusted\":5.0,\"normalized\":0.50}," +
		"{\"id\":\"C\",\"band\":\"top\",\"title\":\"t c\",\"adjusted\":9.0,\"normalized\":0.90}]\n"
	ratings := "{\"r1\":{\"A\":\"minimal\",\"B\":\"disruptive\",\"C\":\"debilitating\"}," +
		"\"r2\":{\"A\":\"minimal\",\"B\":\"disruptive\",\"C\":\"debilitating\"}}\n"
	for path, content := range map[string]string{
		"probe_vectors.json": vectors,
		"probe_ratings.json": ratings,
	} {
		if err := os.WriteFile(filepath.Join(dir, path), []byte(content), 0o600); err != nil {
			t.Fatalf("writing %s: %v", path, err)
		}
	}
	out := captureStdout(t, func() {
		if err := cmdFit([]string{"-out", dir, "-set", "probe", "-constrained"}); err != nil {
			t.Errorf("cmdFit: %v", err)
		}
	})
	if !strings.Contains(out, "U7 zero-under-call constrained refit") || !strings.Contains(out, "VERDICT: FIT") {
		t.Fatalf("report = %q, want the constrained verdict block", out)
	}
}

// TestCmdFitErrorPaths: an unknown set, a vectors file without a ratings
// file, and a ratings sheet that omits a label each fail with their own
// error — the file-joining contract of cmdFit.
func TestCmdFitErrorPaths(t *testing.T) {
	if err := cmdFit([]string{"-out", t.TempDir(), "-set", "nope"}); err == nil {
		t.Fatal("expected the unknown-set refusal")
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "probe_vectors.json"), []byte(`[{"id":"A","normalized":0.1}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdFit([]string{"-out", dir, "-set", "probe"}); err == nil {
		t.Fatal("expected the missing-ratings error")
	}

	if err := os.WriteFile(filepath.Join(dir, "probe_ratings.json"), []byte(`{"r1":{},"r2":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdFit([]string{"-out", dir, "-set", "probe"}); err == nil || !strings.Contains(err.Error(), "missing label") {
		t.Fatalf("err=%v, want the missing-label error from the joined fit", err)
	}
}

// TestFleissKappaDegenerateInputs: no items, or fewer than two raters, is
// n/a — the agreement number must never read as a real value.
func TestFleissKappaDegenerateInputs(t *testing.T) {
	if !math.IsNaN(fleissKappa(nil, 2)) {
		t.Fatal("no items must be NaN")
	}
	if !math.IsNaN(fleissKappa([][4]int{{4, 0, 0, 0}}, 1)) {
		t.Fatal("one rater must be NaN")
	}
}

// TestReportFitWithAMissingRank: a rank with no points is said as "(none)"
// rather than skipped silently.
func TestReportFitWithAMissingRank(t *testing.T) {
	points := []labeledPoint{
		{id: "A", title: "low", norm: 0.10, rank: 0},
		{id: "B", title: "mid", norm: 0.45, rank: 1},
	}
	best, minOrd := fitBest(points)
	out := captureStdout(t, func() { reportFit(points, best, minOrd, 1.0, map[string]map[string]string{"r1": {}}, nil) })
	if !strings.Contains(out, "(none)") {
		t.Fatalf("output = %q, want the (none) line for the empty rank", out)
	}
}
