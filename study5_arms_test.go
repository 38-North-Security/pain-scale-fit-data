package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The tests of the arms build a data directory in a temporary directory. It
// holds the labeled sets, their published labels and the entries of the
// repository, and a journal whose every reply follows the rule below. The
// label files and the configuration are the outputs that the panel runner
// writes for that journal.

// study5FixtureVersion is the model version of every record of the fixture.
const study5FixtureVersion = "example-1"

// study5FixtureSplit reports whether, by the rule, the panel splits two
// against two on the finding at index i in an arm.
func study5FixtureSplit(arm, i int) bool { return (i+arm)%10 == 0 }

// study5FixtureBase is the level, by the rule, of the finding at index i in
// an arm when the panel does not split. A finding at an even index has the
// same level in every arm.
func study5FixtureBase(arm, i int) int {
	if i%2 == 0 {
		return i % 4
	}
	return (i + arm) % 4
}

// study5FixtureLevel is the label, by the rule, of the persona at index p
// for the finding at index i in an arm. On a split the last two personas
// choose the level above the base.
func study5FixtureLevel(arm, p, i int) int {
	x := study5FixtureBase(arm, i)
	if study5FixtureSplit(arm, i) && p >= 2 {
		return (x + 1) % 4
	}
	return x
}

// study5FixtureOdd reports whether, by the rule, the third reply of a
// persona is one level away from the other two. The median is unchanged.
func study5FixtureOdd(arm, p, i int) bool { return (i+p+arm)%7 == 0 }

// study5FixtureLost reports whether, by the rule, the second reply of a
// persona has no valid attempt. The other two replies then agree.
func study5FixtureLost(arm, p, i int) bool {
	return (i+2*p+arm)%13 == 0 && !study5FixtureOdd(arm, p, i)
}

// study5FixtureRetry reports whether, by the rule, the first reply of a
// persona needs a second attempt after an attempt that is not valid.
func study5FixtureRetry(arm, p, i int) bool { return (i+3*p+arm)%5 == 0 }

// study5FixtureTexts returns, by the rule, the text of each attempt of one
// reply. In the arm stopArm the first persona has no valid reply for the
// first finding, so that arm stops.
func study5FixtureTexts(arm, p, i, reply, stopArm int) []string {
	const invalid = "severe\nnot a level"
	level := study5FixtureLevel(arm, p, i)
	switch {
	case arm == stopArm && i == 0 && p == 0, reply == 2 && study5FixtureLost(arm, p, i):
		return []string{invalid, invalid, invalid}
	case reply == 1 && study5FixtureRetry(arm, p, i):
		return []string{invalid, rankWord[level] + "\nreason"}
	case reply == 3 && study5FixtureOdd(arm, p, i):
		level = (level + 1) % 4
	}
	return []string{rankWord[level] + "\nreason"}
}

// study5Fixture is a data directory for the study5 command. ids are the
// findings in the order the command reads them, which is the order of the
// index of the rule.
type study5Fixture struct {
	dir     string
	ids     []string
	marked  map[string]bool
	records int
}

// study5CopyData copies the labeled sets, their ratings and adjudication
// files and the entries of the repository into dir. A set with no tie has
// no adjudication file.
func study5CopyData(t *testing.T, dir string) {
	t.Helper()
	names := []string{study5EntriesFile}
	for _, set := range study5Sets {
		names = append(names, set+study5VectorsSuffix, set+"_ratings.json", adjudicationFile(set))
	}
	for _, name := range names {
		b, err := os.ReadFile(filepath.Join(study5SheetDataDir, name))
		if errors.Is(err, os.ErrNotExist) && strings.HasSuffix(name, "adjudication.json") {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// The fixtures that the tests have built, one per stopped arm. Each is built
// once, into a directory under study5FixtureRoot, and a test works on a copy
// of that directory, so no test changes a built fixture. TestMain removes
// study5FixtureRoot after the tests.
var (
	study5FixtureMu    sync.Mutex
	study5FixtureCache = map[int]study5Fixture{}
	study5FixtureRoot  string
)

// TestMain runs the tests of the package, then removes the directory of the
// built fixtures. A directory that cannot be removed is reported on the
// error stream and does not change the result of the tests.
func TestMain(m *testing.M) {
	code := m.Run()
	study5FixtureMu.Lock()
	root := study5FixtureRoot
	study5FixtureMu.Unlock()
	if root != "" {
		if err := os.RemoveAll(root); err != nil {
			fmt.Fprintln(os.Stderr, "remove the built Study 5 fixtures:", err)
		}
	}
	os.Exit(code)
}

// newStudy5Fixture returns the fixture whose arm stopArm stops, or with no
// stopped arm for 0, in a new temporary directory of the test. The fixture
// is built on the first call for stopArm, and each call copies its files.
func newStudy5Fixture(t *testing.T, stopArm int) study5Fixture {
	t.Helper()
	fx := study5BuiltFixture(t, stopArm)
	dir := t.TempDir()
	study5CopyDir(t, fx.dir, dir)
	fx.dir, fx.ids, fx.marked = dir, slices.Clone(fx.ids), maps.Clone(fx.marked)
	return fx
}

// study5BuiltFixture returns the built fixture of stopArm, and builds it
// when no test has. The lock is held while it builds, so a fixture is built
// once.
func study5BuiltFixture(t *testing.T, stopArm int) study5Fixture {
	t.Helper()
	study5FixtureMu.Lock()
	defer study5FixtureMu.Unlock()
	if fx, ok := study5FixtureCache[stopArm]; ok {
		return fx
	}
	if study5FixtureRoot == "" {
		root, err := os.MkdirTemp("", "study5-fixtures-")
		if err != nil {
			t.Fatal(err)
		}
		study5FixtureRoot = root
	}
	dir, err := os.MkdirTemp(study5FixtureRoot, fmt.Sprintf("stop%d-", stopArm))
	if err != nil {
		t.Fatal(err)
	}
	fx := buildStudy5Fixture(t, dir, stopArm)
	study5FixtureCache[stopArm] = fx
	return fx
}

// study5CopyDir copies each file of the directory from into the directory
// to, with its mode. It fails the test on an entry that is not a regular
// file, because the fixture holds files only.
func study5CopyDir(t *testing.T, from, to string) {
	t.Helper()
	entries, err := os.ReadDir(from)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if !info.Mode().IsRegular() {
			t.Fatalf("the built fixture holds %s, which is not a regular file", e.Name())
		}
		b, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to, e.Name()), b, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
}

// buildStudy5Fixture builds the data directory in dir: the copied data, a
// journal of every attempt by the rule, and the label files and the
// configuration that the panel runner writes for that journal. stopArm names
// the arm that stops, or 0 for none.
func buildStudy5Fixture(t *testing.T, dir string, stopArm int) study5Fixture {
	t.Helper()
	fx := study5Fixture{dir: dir, marked: map[string]bool{}}
	study5CopyData(t, fx.dir)
	findings, err := readStudy5Findings(fx.dir)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := study5ReadPanelEntries(fx.dir, study5FindingCount)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		fx.marked[r.ID] = r.Marked
	}
	for _, f := range findings {
		fx.ids = append(fx.ids, f.ID)
	}
	dig := newStudy5Journal(rows)
	var journal bytes.Buffer
	enc := json.NewEncoder(&journal)
	for _, arm := range study5Arms {
		for i, id := range fx.ids {
			for p, persona := range study5RaterNames {
				for reply := 1; reply <= study5Replies; reply++ {
					texts := study5FixtureTexts(arm.n, p, i, reply, stopArm)
					for k, text := range texts {
						level := ""
						if rank, ok := study5ReplyLevel(text); ok {
							level = rankWord[rank]
						}
						rec := study5Record{Arm: arm.n, Persona: persona, ID: id, Reply: reply, Attempt: k + 1,
							Prompt: dig.prompts[study5ArmKey{arm.n, persona}], Entry: dig.entries[study5ArmKey{arm.n, id}],
							At: "2026-12-10T09:00:00Z", Model: study5FixtureVersion, Sender: study5FakeModel.digest(), Stop: study5FixtureStop(texts),
							Input: study5FixtureInput, Output: study5FixtureOutput, Text: text, Level: level}
						if err := enc.Encode(rec); err != nil {
							t.Fatal(err)
						}
						fx.records++
					}
				}
			}
		}
	}
	path := filepath.Join(fx.dir, study5RepliesFile)
	if err := os.WriteFile(path, journal.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	j, err := study5LoadJournal(path, rows)
	if err != nil {
		t.Fatal(err)
	}
	var stops []*study5ArmStop
	if stopArm > 0 {
		stops = append(stops, &study5ArmStop{arm: stopArm, persona: study5RaterNames[0], id: fx.ids[0]})
	}
	outs, err := study5Outputs(rows, j, study5FakeModel, stops)
	if err != nil {
		t.Fatal(err)
	}
	if err := study5WriteOnce(fx.dir, outs); err != nil {
		t.Fatal(err)
	}
	return fx
}

// The figures that mark a fit of study5LayoutFits in the report. No section
// of the report prints them unless it takes its fit from the fits passed to
// it.
const (
	// study5LayoutShift is the distance of each threshold of
	// study5LayoutTriple from the frozen threshold.
	study5LayoutShift = 0.01
	// study5LayoutZeroLOO is the leave-one-out figure of the
	// zero-underestimate fit.
	study5LayoutZeroLOO = 0.25
	// study5LayoutFreeLOO is the leave-one-out figure of the fit with
	// underestimates permitted.
	study5LayoutFreeLOO = 0.75
	// study5LayoutZeroMark and study5LayoutFreeMark are the end of a line
	// that printStudy5Fit prints for each of the two fits.
	study5LayoutZeroMark = "LOO  25.0%  {0.1195, 0.3183, 0.5024}\n"
	study5LayoutFreeMark = "LOO  75.0%  {0.1195, 0.3183, 0.5024}\n"
	// study5LayoutMovement is the movement line of Study 2 for the triple.
	study5LayoutMovement = "  movement from the frozen thresholds   narrow 0.0100   disruptive 0.0100   debilitating 0.0100\n"
)

// study5LayoutTriple is the triple at which study5LayoutFits cuts.
var study5LayoutTriple = triple{
	narrow:       lockedThresholds.narrow + study5LayoutShift,
	disruptive:   lockedThresholds.disruptive + study5LayoutShift,
	debilitating: lockedThresholds.debilitating + study5LayoutShift,
}

// study5LayoutFits returns the fits of the tests that hold the layout and the
// counts of the report. Each cuts the points at study5LayoutTriple and
// carries a fixed leave-one-out figure, so it fits no threshold, and a line
// of the report shows which of the two it came from. The zero-underestimate
// one has no fit when a limited finding is labeled debilitating, so the
// report still prints the line of a score with no fit.
// TestStudy5ReportCommandFits holds the fits of the command.
func study5LayoutFits() study5Fitter {
	at := func(points []labeledPoint, loo float64) study5Fit {
		if len(points) == 0 {
			return study5Fit{loo: math.NaN()}
		}
		f := study5At(points, study5LayoutTriple)
		f.loo = loo
		return f
	}
	return study5Fitter{
		zeroUnder: func(points []labeledPoint) study5Fit {
			if len(study5NoFitIDs(points)) > 0 {
				return study5Fit{loo: math.NaN()}
			}
			return at(points, study5LayoutZeroLOO)
		},
		free: func(points []labeledPoint) study5Fit { return at(points, study5LayoutFreeLOO) },
	}
}

// study5LinesFrom returns the lines of sec that start with prefix, each with
// its line feed.
func study5LinesFrom(sec, prefix string) []string {
	var out []string
	for _, line := range strings.SplitAfter(sec, "\n") {
		if strings.HasPrefix(line, prefix) {
			out = append(out, line)
		}
	}
	return out
}

// study5CheckFitLines fails the test unless sec, a section that
// reportStudy5Fits printed for rows, holds for each score one line of each
// of the two fits, each from that fit of study5LayoutFits, and one line at
// the frozen thresholds. The zero-underestimate line of a score ends in the
// mark of that fit, or states that the score has no fit when rows hold a
// limited finding labeled debilitating under the score. The section holds no
// other line of a fit, and at least one score has a zero-underestimate fit.
func study5CheckFitLines(t *testing.T, what, sec string, rows []study5Row) {
	t.Helper()
	const noFit = "zero underestimates    no thresholds meet the condition\n"
	n, fitted := len(study5ScoreNames), 0
	for _, name := range study5ScoreNames {
		end := study5LayoutZeroMark
		if len(study5NoFitIDs(study5Points(rows, name))) > 0 {
			end = noFit
		} else {
			fitted++
		}
		zero := study5LinesFrom(sec, fmt.Sprintf("  %-4s zero underestimates", name))
		if len(zero) != 1 || !strings.HasSuffix(zero[0], end) {
			t.Errorf("%s, score %s: the zero-underestimate lines are %q, want one line that ends %q", what, name, zero, end)
		}
		free := study5LinesFrom(sec, fmt.Sprintf("  %-4s underestimates allowed", name))
		if len(free) != 1 || !strings.HasSuffix(free[0], study5LayoutFreeMark) {
			t.Errorf("%s, score %s: the lines with underestimates allowed are %q, want one line that ends %q",
				what, name, free, study5LayoutFreeMark)
		}
	}
	if zero, free := strings.Count(sec, " zero underestimates "), strings.Count(sec, " underestimates allowed "); zero != n || free != n || fitted == 0 {
		t.Errorf("%s: %d zero-underestimate lines and %d lines with underestimates allowed, want %d of each; "+
			"%d scores have a zero-underestimate fit, want at least one, in\n%s", what, zero, free, n, fitted, sec)
	}
	frozen := fmt.Sprintf("LOO %6s  {%.4f, %.4f, %.4f}\n", study5NotAvailable,
		lockedThresholds.narrow, lockedThresholds.disruptive, lockedThresholds.debilitating)
	if strings.Count(sec, frozen) != 1 {
		t.Errorf("%s: want one line at the frozen thresholds that ends %q, in\n%s", what, frozen, sec)
	}
}

// study5RunCommand prints the report of the study5 command on dir with the
// fits of study5LayoutFits, and returns what it printed and its error. A
// reader drains the pipe while the report prints, so a long report cannot
// fill it.
func study5RunCommand(t *testing.T, dir string) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan string)
	go study5Drain(r, done)
	old := os.Stdout
	os.Stdout = w
	cmdErr := reportStudy5(dir, study5LayoutFits())
	os.Stdout = old
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return <-done, cmdErr
}

// study5Drain reads r to its end and sends what it read on done. A read
// error is appended to the text, so the test that reads it fails.
func study5Drain(r io.Reader, done chan<- string) {
	var b bytes.Buffer
	if _, err := io.Copy(&b, r); err != nil {
		b.WriteString("\nthe output could not be read: " + err.Error())
	}
	done <- b.String()
}

// study5Section returns the part of out from the heading that opens with
// head to the next heading, and fails the test when out has no such heading.
func study5Section(t *testing.T, out, head string) string {
	t.Helper()
	at := strings.Index(out, "\n--- "+head)
	if at < 0 {
		t.Fatalf("the report has no section %q", head)
	}
	rest := out[at+1:]
	if end := strings.Index(rest[1:], "\n--- "); end >= 0 {
		return rest[:end+1]
	}
	return rest
}

// study5FixtureShift returns, by the rule, the number of findings whose label
// rose, fell and stayed from one arm to another, and the number left out.
func study5FixtureShift(n, from, to int) (rose, fell, stayed, left int) {
	for i := 0; i < n; i++ {
		if study5FixtureSplit(from, i) || study5FixtureSplit(to, i) {
			left++
			continue
		}
		a, b := study5FixtureBase(from, i), study5FixtureBase(to, i)
		switch {
		case b > a:
			rose++
		case b < a:
			fell++
		default:
			stayed++
		}
	}
	return rose, fell, stayed, left
}

// study5WantShift returns the lines of a pair of arms that the rule gives.
func study5WantShift(n, from, to int) string {
	rose, fell, stayed, left := study5FixtureShift(n, from, to)
	return fmt.Sprintf("  rose %d   fell %d   stayed %d\n  left out, with no panel label in one of the two arms %d\n",
		rose, fell, stayed, left)
}

// study5WantPersonaLines returns the line of each arm in the section of the
// replies that were not the same level, by the rule.
func study5WantPersonaLines(n int) []string {
	var lines []string
	for _, arm := range study5Arms {
		line := fmt.Sprintf("  arm %d", arm.n)
		for p, persona := range study5RaterNames {
			count := 0
			for i := 0; i < n; i++ {
				if study5FixtureOdd(arm.n, p, i) || study5FixtureLost(arm.n, p, i) {
					count++
				}
			}
			line += fmt.Sprintf("   %s %d", persona, count)
		}
		lines = append(lines, line+"\n")
	}
	return lines
}

// study5WantInvalidTotal returns the line of the totals of the replies that
// were not valid, by the rule.
func study5WantInvalidTotal(n int) string {
	var records, replies int
	for _, arm := range study5Arms {
		for p := range study5RaterNames {
			for i := 0; i < n; i++ {
				if study5FixtureRetry(arm.n, p, i) {
					records++
				}
				if study5FixtureLost(arm.n, p, i) {
					records += study5Attempts
					replies++
				}
			}
		}
	}
	return fmt.Sprintf("  total   records with no level %d   replies with no level after 3 attempts %d\n", records, replies)
}

// The token counts of every record of the fixture.
const (
	// study5FixtureInput is the input token count of each record.
	study5FixtureInput = 120
	// study5FixtureOutput is the output token count of each record.
	study5FixtureOutput = 8
)

// study5FixtureStop is the stop reason, by the rule, of every attempt of a
// reply with the texts given: declined for a reply with no valid attempt,
// and end for any other reply, so a reply that is not valid and that ends
// normally counts under end.
func study5FixtureStop(texts []string) string {
	if len(texts) == study5Attempts {
		return "declined"
	}
	return "end"
}

// study5FixtureInvalid returns, by the rule, the number of records with no
// level in the fixture with no stopped arm.
func study5FixtureInvalid(n int) int {
	count := 0
	for _, arm := range study5Arms {
		for i := 0; i < n; i++ {
			for p := range study5RaterNames {
				for reply := 1; reply <= study5Replies; reply++ {
					for _, text := range study5FixtureTexts(arm.n, p, i, reply, 0) {
						if _, ok := study5ReplyLevel(text); !ok {
							count++
						}
					}
				}
			}
		}
	}
	return count
}

// study5WantStopLines returns, by the rule, the line of each arm and the line
// of the totals of the records by stop reason, in the fixture with no
// stopped arm.
func study5WantStopLines(n int) []string {
	var lines []string
	var declined, end int
	for _, arm := range study5Arms {
		counts := map[string]int{}
		for i := 0; i < n; i++ {
			for p := range study5RaterNames {
				for reply := 1; reply <= study5Replies; reply++ {
					texts := study5FixtureTexts(arm.n, p, i, reply, 0)
					counts[study5FixtureStop(texts)] += len(texts)
				}
			}
		}
		lines = append(lines, fmt.Sprintf("  arm %d   records by stop reason   \"declined\" %d   \"end\" %d\n",
			arm.n, counts["declined"], counts["end"]))
		declined, end = declined+counts["declined"], end+counts["end"]
	}
	return append(lines, fmt.Sprintf("  total   records by stop reason   \"declined\" %d   \"end\" %d\n", declined, end))
}

// study5WantStudy2 returns the share line and the largest-difference line of
// arm 1 against the published labels, by the rule.
func study5WantStudy2(t *testing.T, fx study5Fixture) string {
	t.Helper()
	published, err := study5PublishedLabels(fx.dir)
	if err != nil {
		t.Fatal(err)
	}
	var same, labeled, largest int
	for i, id := range fx.ids {
		if study5FixtureSplit(1, i) {
			continue
		}
		labeled++
		diff := study5FixtureBase(1, i) - published[id]
		largest = max(largest, diff, -diff)
		if diff == 0 {
			same++
		}
	}
	return fmt.Sprintf("findings with a panel label that carry the published label %d/%d (%.1f%%)\n"+
		"largest difference from the published label, in levels %d\n",
		same, labeled, 100*float64(same)/float64(labeled), largest)
}

// TestStudy5ArmsReport runs the study5 command on the fixture and holds each
// figure that names an arm, the replies or the unmarked findings, and the
// figures of arm 1 as the first panel of Study 2, to the numbers the rule
// gives.
func TestStudy5ArmsReport(t *testing.T) {
	fx := newStudy5Fixture(t, 0)
	out, err := study5RunCommand(t, fx.dir)
	if err != nil {
		t.Fatalf("study5 on the fixture: %v", err)
	}
	data, err := loadStudy5Data(fx.dir)
	if err != nil {
		t.Fatal(err)
	}
	n := len(fx.ids)
	for _, pair := range study5ArmPairs {
		sec := study5Section(t, out, fmt.Sprintf("The labels of arm %d against the labels of arm %d", pair[0], pair[1]))
		if want := study5WantShift(n, pair[0], pair[1]); !strings.Contains(sec, want) {
			t.Errorf("arm %d against arm %d: want %q in\n%s", pair[0], pair[1], want, sec)
		}
	}
	for _, arm := range study5NoVerdictArms {
		sec := study5Section(t, out, fmt.Sprintf("The Fleiss kappa and the fit figures of each score for the labels of arm %d", arm))
		splits := 0
		for i := 0; i < n; i++ {
			if study5FixtureSplit(arm, i) {
				splits++
			}
		}
		for _, want := range []string{
			"They carry no verdict", fmt.Sprintf("   2-2 splits %d   findings with no panel label %d\n", splits, splits),
			fmt.Sprintf("Fits to the labels of arm %d:\n", arm), "  A    frozen thresholds",
		} {
			if !strings.Contains(sec, want) {
				t.Errorf("arm %d fits: want %q in\n%s", arm, want, sec)
			}
		}
		if strings.Contains(sec, study5IsCandidate) {
			t.Errorf("arm %d fits carry a verdict:\n%s", arm, sec)
		}
		study5CheckFitLines(t, fmt.Sprintf("arm %d fits", arm), sec, data.armRows(arm))
	}
	var golden []study5Row
	for _, r := range data.rows {
		if r.finding.set == setGolden {
			golden = append(golden, r)
		}
	}
	study5CheckFitLines(t, "all labeled sets", study5Section(t, out, "all labeled sets"), data.rows)
	study5CheckFitLines(t, "main labeled set", study5Section(t, out, "main labeled set"), golden)
	sec := study5Section(t, out, "For each persona in each arm")
	for _, want := range study5WantPersonaLines(n) {
		if !strings.Contains(sec, want) {
			t.Errorf("replies not the same level: want %q in\n%s", want, sec)
		}
	}
	sec = study5Section(t, out, "The number of replies that were not valid")
	if want := study5WantInvalidTotal(n); !strings.Contains(sec, want) {
		t.Errorf("replies not valid: want %q", want)
	}
	for _, want := range study5WantStopLines(n) {
		if !strings.Contains(sec, want) || strings.Contains(want, "\"declined\" 0 ") {
			t.Errorf("records by stop reason: want %q, with declined records staged, in\n%s", want, sec)
		}
	}
	unmarked, labeled := 0, 0
	for i, id := range fx.ids {
		if !fx.marked[id] {
			unmarked++
			if !study5FixtureSplit(3, i) {
				labeled++
			}
		}
	}
	sec = study5Section(t, out, "The 10 unmarked findings")
	want := fmt.Sprintf("unmarked findings 10   with a panel label of arm 3 %d\n", labeled)
	if unmarked != 10 || !strings.Contains(sec, want) || !strings.Contains(sec, "The plan draws no verdict from them") {
		t.Errorf("unmarked findings: %d by the entries, want 10, and want %q in\n%s", unmarked, want, sec)
	}
	for _, name := range append([]string{study5ScoreA}, study5CandidateNames...) {
		if !strings.Contains(sec, fmt.Sprintf("  %-4s arm 3 thresholds", name)) {
			t.Errorf("unmarked findings: no line for score %s in\n%s", name, sec)
		}
	}
	sec = study5Section(t, out, "Study 2, first panel")
	for _, want := range []string{
		study5WantStudy2(t, fx), "  A    zero underestimates", study5LayoutZeroMark, study5LayoutMovement,
	} {
		if !strings.Contains(sec, want) {
			t.Errorf("Study 2: want %q in\n%s", want, sec)
		}
	}
}

// TestStudy5ArmsStoppedArm runs the study5 command on a fixture whose arm 2
// stopped. The command succeeds, each section that needs the labels of arm
// 2 prints the stop line in place of its figures, and arm 3 against arm 4
// still prints its figures.
func TestStudy5ArmsStoppedArm(t *testing.T) {
	fx := newStudy5Fixture(t, 2)
	out, err := study5RunCommand(t, fx.dir)
	if err != nil {
		t.Fatalf("study5 with arm 2 stopped: %v", err)
	}
	stop := fmt.Sprintf(study5StoppedLine, 2)
	for _, head := range []string{
		"The labels of arm 1 against the labels of arm 2", "The labels of arm 2 against the labels of arm 3",
		"The Fleiss kappa and the fit figures of each score for the labels of arm 2", "For each persona in each arm",
	} {
		sec := study5Section(t, out, head)
		if !strings.Contains(sec, stop) || strings.Contains(sec, "  rose ") || strings.Contains(sec, "Fits to") ||
			strings.Contains(sec, "  arm 2   3pao") {
			t.Errorf("%s: want the stop line of arm 2 and no figure of it in\n%s", head, sec)
		}
	}
	sec := study5Section(t, out, "The labels of arm 3 against the labels of arm 4")
	if want := study5WantShift(len(fx.ids), 3, 4); !strings.Contains(sec, want) || strings.Contains(sec, stop) {
		t.Errorf("arm 3 against arm 4: want %q and no stop line in\n%s", want, sec)
	}
	if sec := study5Section(t, out, "The Fleiss kappa and the fit figures of each score for the labels of arm 4"); !strings.Contains(sec, "Fits to the labels of arm 4:") {
		t.Errorf("arm 4 fits: want its figures in\n%s", sec)
	}
}

// study5EditConfiguration returns an edit of the fixture that changes its
// configuration.
func study5EditConfiguration(change func(*study5Configuration)) func(*testing.T, study5Fixture) {
	return func(t *testing.T, fx study5Fixture) {
		t.Helper()
		path := filepath.Join(fx.dir, study5ConfigurationFile)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var cfg study5Configuration
		if err := json.Unmarshal(b, &cfg); err != nil {
			t.Fatal(err)
		}
		change(&cfg)
		if b, err = study5JSON(cfg); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// study5RemoveFile returns an edit of the fixture that removes one file.
func study5RemoveFile(name string) func(*testing.T, study5Fixture) {
	return func(t *testing.T, fx study5Fixture) {
		t.Helper()
		if err := os.Remove(filepath.Join(fx.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

// study5ChangedWord is a label file changed in one word: the label of the
// persona at index p for the finding at index k in an arm.
type study5ChangedWord struct{ arm, p, k int }

// edit writes the changed word into the label file of the arm.
func (c study5ChangedWord) edit(t *testing.T, fx study5Fixture) {
	t.Helper()
	path := filepath.Join(fx.dir, study5Arms[c.arm-1].ratings)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ratings map[string]map[string]string
	if err := json.Unmarshal(b, &ratings); err != nil {
		t.Fatal(err)
	}
	ratings[study5RaterNames[c.p]][fx.ids[c.k]] = rankWord[(study5FixtureLevel(c.arm, c.p, c.k)+1)%4]
	writeStudy5JSON(t, fx.dir, study5Arms[c.arm-1].ratings, ratings)
}

// want is the error that names the arm, the persona and the finding.
func (c study5ChangedWord) want(fx study5Fixture) string {
	old := study5FixtureLevel(c.arm, c.p, c.k)
	return fmt.Sprintf("arm %d: %s gives the persona %s the label %s for the finding %s, and the journal gives %s",
		c.arm, study5Arms[c.arm-1].ratings, study5RaterNames[c.p], rankWord[(old+1)%4], fx.ids[c.k], rankWord[old])
}

// TestStudy5ArmsFailClosed holds the study5 command to each refusal of its
// inputs, with the error text pinned, and to printing nothing before every
// input has passed. The changed-word cases stand at each arm and at the
// first, a middle and the last persona and finding.
func TestStudy5ArmsFailClosed(t *testing.T) {
	type failCase struct {
		name string
		stop int
		edit func(*testing.T, study5Fixture)
		want func(study5Fixture) string
	}
	// at is the error of an input file that the case removed: the text, then
	// the error that call returns for the file, which names its path. That
	// error also names the call of the operating system, and the name differs
	// between Linux and Windows, so the test takes the error from the call
	// and does not write the name.
	at := func(name, text string, call func(string) error) func(study5Fixture) string {
		return func(fx study5Fixture) string { return text + fmt.Sprint(call(filepath.Join(fx.dir, name))) }
	}
	stat := func(path string) error {
		_, err := os.Stat(path)
		return err
	}
	read := func(path string) error {
		_, err := os.ReadFile(path)
		return err
	}
	fixed := func(text string) func(study5Fixture) string { return func(study5Fixture) string { return text } }
	cases := []failCase{
		{"journal absent", 0, study5RemoveFile(study5RepliesFile), at(study5RepliesFile, "the journal of the panel replies: ", stat)},
		{"journal empty", 0, func(t *testing.T, fx study5Fixture) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(fx.dir, study5RepliesFile), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, func(fx study5Fixture) string {
			return fmt.Sprintf("the journal %s holds no record", filepath.Join(fx.dir, study5RepliesFile))
		}},
		{"configuration absent", 0, study5RemoveFile(study5ConfigurationFile),
			at(study5ConfigurationFile, "read the configuration of the panel: ", read)},
		{"configuration version", 0, study5EditConfiguration(func(c *study5Configuration) { c.Version = "example-2" }),
			fixed(`names the model version "example-2", and the journal names "example-1"`)},
		{"configuration sampling", 0, study5EditConfiguration(func(c *study5Configuration) { c.Sampling = "a temperature of 0.5" }),
			fixed(`describes the sender command as the developer "Example Labs", the model "example" and the sampling ` +
				`"a temperature of 0.5", and the digest of that description is not the digest that the journal names. ` +
				"One description covers all records")},
		{"configuration replies", 0, study5EditConfiguration(func(c *study5Configuration) { c.Replies++ }),
			func(fx study5Fixture) string {
				return fmt.Sprintf("counts %d replies, and the journal holds %d records", fx.records+1, fx.records)
			}},
		{"configuration invalid", 0, study5EditConfiguration(func(c *study5Configuration) { c.Invalid++ }),
			func(fx study5Fixture) string {
				n := study5FixtureInvalid(len(fx.ids))
				return fmt.Sprintf("counts %d replies that were not valid, and the journal holds %d records with no level", n+1, n)
			}},
		{"configuration input", 0, study5EditConfiguration(func(c *study5Configuration) { c.Input++ }),
			func(fx study5Fixture) string {
				n := study5FixtureInput * fx.records
				return fmt.Sprintf("sums %d input tokens, and the journal sums %d", n+1, n)
			}},
		{"configuration output", 0, study5EditConfiguration(func(c *study5Configuration) { c.Output++ }),
			func(fx study5Fixture) string {
				n := study5FixtureOutput * fx.records
				return fmt.Sprintf("sums %d output tokens, and the journal sums %d", n+1, n)
			}},
		{"unknown stopped arm", 0, study5EditConfiguration(func(c *study5Configuration) { c.Stopped = []int{5} }),
			fixed("lists the unknown arm 5 as stopped")},
		{"arm 2 absent and not stopped", 0, study5RemoveFile(study5Arms[1].ratings),
			fixed("the label file study5_arm2_ratings.json of arm 2 is absent, and study5_configuration.json does not list the arm as stopped")},
		{"arm 2 present and stopped", 2, func(t *testing.T, fx study5Fixture) {
			t.Helper()
			b, err := os.ReadFile(filepath.Join(fx.dir, study5Arms[0].ratings))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fx.dir, study5Arms[1].ratings), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}, fixed("arm 2 is listed as stopped in study5_configuration.json, and its label file study5_arm2_ratings.json exists")},
		{"arm 2 stopped with no stop in the journal", 0, func(t *testing.T, fx study5Fixture) {
			t.Helper()
			study5RemoveFile(study5Arms[1].ratings)(t, fx)
			study5EditConfiguration(func(c *study5Configuration) { c.Stopped = []int{2} })(t, fx)
		}, fixed("arm 2 is listed as stopped in study5_configuration.json, and the journal shows no persona and finding")},
		{"arm 3 absent", 0, study5RemoveFile(study5RatingsFile), at(study5RatingsFile, "read the Study 5 panel labels: ", read)},
	}
	for _, c := range []study5ChangedWord{{1, 0, 0}, {2, 1, 67}, {3, 2, 68}, {4, 3, study5FindingCount - 1}} {
		cases = append(cases, failCase{fmt.Sprintf("arm %d changed in one word", c.arm), 0, c.edit, c.want})
	}
	for _, k := range []int{0, 7, 15} {
		cases = append(cases, failCase{fmt.Sprintf("prompt %d changed", k), 0,
			study5EditConfiguration(func(c *study5Configuration) { c.Prompts[k].System += " changed" }),
			fixed("records prompts that are not the 16 system prompts that the code builds, in order")})
	}
	cases = append(cases, failCase{"the entry of arm 4 of a middle finding changed", 0, func(t *testing.T, fx study5Fixture) {
		t.Helper()
		rows, err := study5ReadPanelEntries(fx.dir, study5FindingCount)
		if err != nil {
			t.Fatal(err)
		}
		for i := range rows {
			if rows[i].ID == fx.ids[67] {
				rows[i].Removed = study5NewEntry(rows[i].Removed.Finding+" changed", rows[i].Removed.Context)
			}
		}
		study5WriteEntries(t, fx.dir, rows)
	}, func(fx study5Fixture) string {
		return fmt.Sprintf("arm 4, persona %s, finding %s: the record names the entry digest", study5RaterNames[0], fx.ids[67])
	}})
	for _, tc := range cases {
		fx := newStudy5Fixture(t, tc.stop)
		tc.edit(t, fx)
		out, err := study5RunCommand(t, fx.dir)
		if want := tc.want(fx); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want an error containing %q", tc.name, err, want)
		}
		if out != "" {
			t.Errorf("%s: the command printed %d bytes before its inputs passed", tc.name, len(out))
		}
	}
}

// study5SampleStep is the step between the findings that
// TestStudy5ReportCommandFits reads, so the test fits about one finding in
// eleven. A leave-one-out figure fits the thresholds once per finding, and
// the fits over all 135 findings take minutes under the race detector.
const study5SampleStep = 11

// study5SampleRows returns every finding at a multiple of study5SampleStep in
// the data of the repository, with its scores, and with its published label
// as its panel label. The first of them on a classification with no High
// requirement is labeled debilitating instead, so each requirement-limited
// score has no zero-underestimate fit.
func study5SampleRows(t *testing.T) []study5Row {
	t.Helper()
	findings, err := readStudy5Findings(study5SheetDataDir)
	if err != nil {
		t.Fatal(err)
	}
	published, err := study5PublishedLabels(study5SheetDataDir)
	if err != nil {
		t.Fatal(err)
	}
	var rows []study5Row
	for i := 0; i < len(findings); i += study5SampleStep {
		f := findings[i]
		s, err := study5Score(f)
		if err != nil {
			t.Fatal(err)
		}
		p, ok := published[f.ID]
		if !ok {
			t.Fatalf("finding %s has no published label", f.ID)
		}
		rows = append(rows, study5Row{finding: f, scores: s, label: study5Label{rank: p}, published: p})
	}
	for i := range rows {
		if !study5Classes[rows[i].finding.Classification].anyHigh() {
			rows[i].label.rank = wordRank[wordDebilitating]
			return rows
		}
	}
	t.Fatal("the sample holds no finding on a classification with no High requirement")
	return nil
}

// TestStudy5ReportCommandFits holds the fits of the study5 command to the fit
// functions. On a sample of the findings, reportStudy5Fits with
// study5CommandFits prints, for each score, the figures of fitBestConstrained
// with loocvConstrained and of fitBest with loocv, and returns the first of
// them. Every line of a fit carries a leave-one-out figure. The sample holds
// a score with a zero-underestimate fit and a score with none.
func TestStudy5ReportCommandFits(t *testing.T) {
	rows := study5SampleRows(t)
	if len(rows) < 10 {
		t.Fatalf("the sample holds %d findings, want at least 10", len(rows))
	}
	var got map[string]study5Fit
	out := captureStdout(t, func() { got = reportStudy5Fits(rows, study5CommandFits()) })
	want := map[string]study5Fit{}
	feasible, none := 0, 0
	wantOut := captureStdout(t, func() {
		for _, name := range study5ScoreNames {
			points := study5Points(rows, name)
			zero := study5Fit{loo: math.NaN()}
			if tr, ordinal, _ := fitBestConstrained(points); ordinal != math.MaxInt {
				zero = study5At(points, tr)
				zero.loo = loocvConstrained(points)
				feasible++
			} else {
				none++
			}
			want[name] = zero
			printStudy5Fit(name, "zero underestimates", zero, len(points))
			if ids := study5NoFitIDs(points); !zero.feasible && len(ids) > 0 {
				fmt.Printf("       labeled debilitating and limited to disruptive: %s\n", strings.Join(ids, ", "))
			}
			tr, _ := fitBest(points)
			free := study5At(points, tr)
			free.loo = loocv(points)
			printStudy5Fit(name, "underestimates allowed", free, len(points))
		}
		points := study5Points(rows, study5ScoreA)
		printStudy5Fit(study5ScoreA, "frozen thresholds", study5At(points, lockedThresholds), len(points))
	})
	if out != wantOut {
		t.Errorf("the fit figures of the command:\n got %s\nwant %s", out, wantOut)
	}
	if feasible == 0 || none == 0 {
		t.Errorf("the sample has %d scores with a zero-underestimate fit and %d with none, want at least one of each", feasible, none)
	}
	for _, name := range study5ScoreNames {
		g, w := got[name], want[name]
		if g.feasible != w.feasible || (g.feasible && g != w) {
			t.Errorf("score %s: the report returned %+v, want %+v", name, g, w)
		}
	}
	fitLines := 2*len(study5ScoreNames) - none
	if n := strings.Count(out, "%  {"); n != fitLines {
		t.Errorf("%d lines carry a leave-one-out figure, want the %d lines of a fit:\n%s", n, fitLines, out)
	}
	if n := strings.Count(out, study5NotAvailable); n != 1 {
		t.Errorf("%d lines carry no leave-one-out figure, want only the line of the frozen thresholds:\n%s", n, out)
	}
}

// TestStudy5ShiftOutputUnchanged holds the table of the panel labels against
// the published labels, which reportStudy5Subset prints, to the text the
// report printed before the table took two rank maps. X3 has no panel label
// and is left out. Three labels rose and one fell, so a table that reads the
// published labels as the later ones prints other counts.
func TestStudy5ShiftOutputUnchanged(t *testing.T) {
	row := func(id string, counts [4]int, published int) study5Row {
		return study5Row{finding: study5Finding{ID: id, Classification: "Ancillary"}, label: study5LabelOf(counts), published: published}
	}
	rows := []study5Row{
		row("X1", [4]int{0, 4, 0, 0}, 0), row("X2", [4]int{0, 0, 4, 0}, 2),
		row("X3", [4]int{2, 2, 0, 0}, 3), row("X4", [4]int{4, 0, 0, 0}, 1),
		row("X5", [4]int{0, 0, 0, 4}, 0), row("X6", [4]int{0, 0, 0, 4}, 2),
	}
	out := captureStdout(t, func() { reportStudy5Subset("subset", rows, study5LayoutFits()) })
	right := func(s string) string { return strings.Repeat(" ", 13-len(s)) + s }
	line := func(word string, cells ...string) string {
		s := "  " + word + strings.Repeat(" ", 13-len(word))
		for _, c := range cells {
			s += " " + right(c)
		}
		return s + "\n"
	}
	want := "Study 5 label (rows) against published label (columns):\n" +
		line("", "minimal", "narrow", "disruptive", "debilitating") +
		line("minimal", "0", "1", "0", "0") +
		line("narrow", "1", "0", "0", "0") +
		line("disruptive", "0", "0", "1", "0") +
		line("debilitating", "1", "0", "1", "0") +
		"  rose 3   fell 1   stayed 1\nFits to the Study 5 panel labels:\n"
	if !strings.Contains(out, want) {
		t.Errorf("the table of the panel labels against the published labels changed:\n got %q\nwant it to hold %q", out, want)
	}
}
