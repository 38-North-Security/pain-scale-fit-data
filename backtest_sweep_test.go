package main

import (
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The CVEs of the fixture of M7. Each has one role.
const (
	btSwA = "CVE-2025-1001" // EPSS 0.30 on the first three days only: the hand example; KEV addition
	btSwB = "CVE-2025-1002" // EPSS 0.90 on every day, percentile 0.80: C4 and not C2; KEV addition
	btSwC = "CVE-2025-1003" // EPSS 0.70 from 2025-04-01, percentile 0.96: C2; KEV addition read with C2 and not C4
	btSwD = "CVE-2025-1004" // EPSS 0.50 on every day: C4 with the window of 14 days on 2025-04-01 only; KEV addition
	btSwE = "CVE-2025-1005" // EPSS 0.95 from 2025-04-01, percentile 0.99; listed before the KEV additions
	btSwF = "CVE-2025-1006" // EPSS 0.10 from 2025-06-01; KEV addition read on a day with a row for 90 days
	btSwG = "CVE-2025-1007" // EPSS 0.01 on every day; not listed
	btSwH = "CVE-2025-1008" // KEV addition with no EPSS row
)

// btSweepTestGrid is the grid of the tests. The window of 2 days holds the
// hand example, the window of 14 days the hand-computed cell, and the window
// of 90 days a window that the early snapshot days are too short for.
var btSweepTestGrid = btGrid{
	Windows: []btWindow{{btWindowAll, 0}, {"2", 2}, {"14", 14}, {"90", 90}},
	Cutoffs: []float64{0.02, 0.10},
}

// btSweepFixture writes the inputs directory of M7: eight EPSS files, on
// 2025-03-17 to 2025-03-19 and on the snapshot days 2025-04-01 to 2025-07-31.
// Between two monthly files, a window of 14 days on a snapshot day holds the
// file of that day only, and on 2025-04-01 also the file of 2025-03-19.
func btSweepFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	a, b, c, d := btSwA+",0.30000,0.50000", btSwB+",0.90000,0.80000", btSwC+",0.70000,0.96000", btSwD+",0.50000,0.40000"
	e, f, g := btSwE+",0.95000,0.99000", btSwF+",0.10000,0.30000", btSwG+",0.01000,0.05000"
	early, spring, summer := []string{a, b, d, g}, []string{b, c, d, e, g}, []string{b, c, d, e, f, g}
	for day, rows := range map[string][]string{
		"2025-03-17": early, "2025-03-18": early, "2025-03-19": early, "2025-04-01": spring, "2025-05-01": spring,
		"2025-06-01": summer, "2025-07-01": summer, "2025-07-31": summer,
	} {
		btWriteFile(t, filepath.Join(dir, "epss", "epss_scores-"+day+".csv.gz"),
			btGzip(t, btEPSSContent("v2025.03.14", day, rows)))
	}
	var kev []string
	for _, l := range [][2]string{
		{btSwA, "2025-04-18"}, {btSwB, "2025-05-31"}, {btSwC, "2025-07-25"}, {btSwD, "2025-05-10"},
		{btSwE, "2025-03-25"}, {btSwF, "2025-07-20"}, {btSwH, "2025-05-20"},
	} {
		kev = append(kev, `{"cveID":"`+l[0]+`","dateAdded":"`+l[1]+`"}`)
	}
	btWriteFile(t, filepath.Join(dir, "kev", "known_exploited_vulnerabilities.json"),
		[]byte(`{"vulnerabilities":[`+strings.Join(kev, ",")+`]}`))
	btWriteFile(t, filepath.Join(dir, "nvd", "nvdcve-2.0-2025.json.gz"), btGzip(t, `{"vulnerabilities":[`+btRecord(btSwA, "")+`]}`))
	return dir
}

func btRunSweepFixture(t *testing.T) (*btReport, string) {
	t.Helper()
	out := t.TempDir()
	rep, err := btRun(btSweepFixture(t), out, &btSweepTestGrid)
	if err != nil {
		t.Fatal(err)
	}
	if rep.M7 == nil {
		t.Fatal("the run with a grid holds no M7")
	}
	return rep, out
}

// TestBacktestSweepWindowedLEVHandExample: A has EPSS 0.30 on 2025-03-17 to
// 2025-03-19 and is read on 2025-03-19, 30 days before its listing. The window
// all gives 1 - 0.99^3, and the window of 2 days takes 2025-03-18 and
// 2025-03-19 and gives 1 - 0.99^2.
func TestBacktestSweepWindowedLEVHandExample(t *testing.T) {
	rep, _ := btRunSweepFixture(t)
	if rep.M7.adds[0].CVE != btSwA {
		t.Fatalf("the first KEV addition is %s, want %s", rep.M7.adds[0].CVE, btSwA)
	}
	for wi, want := range []float64{1 - math.Pow(0.99, 3), 1 - math.Pow(0.99, 2)} {
		got := rep.M7.reads[0][wi]
		if got == nil || math.Abs(*got-want) > 1e-12 {
			t.Errorf("window %s: LEV value %v, want %.12f", btSweepTestGrid.Windows[wi].Name, btDeref(got), want)
		}
	}
}

// TestBacktestSweepShortHistoryHasNoRow: a day with fewer than w days from D0
// to it, counted with both ends, has no row for the window of w days, on a
// snapshot day and on the read day of a KEV addition.
func TestBacktestSweepShortHistoryHasNoRow(t *testing.T) {
	d0, err := btParseDay(btD0Date)
	if err != nil {
		t.Fatal(err)
	}
	w16 := btWindow{"16", 16}
	if !btHasRow(d0+15, d0, w16) || btHasRow(d0+14, d0, w16) || !btHasRow(d0, d0, btSweepTestGrid.Windows[0]) {
		t.Error("the 16th day from D0 has no row for 16 days, the 15th has one, or D0 has no row for the window all")
	}
	rep, _ := btRunSweepFixture(t)
	five := []string{"2025-04-01", "2025-05-01", "2025-06-01", "2025-07-01", "2025-07-31"}
	// A is read on 2025-03-19, the third day; F on 2025-06-20 and C on
	// 2025-06-25 are the reads on or after 2025-06-14, the 90th day.
	want := []struct {
		days []string
		read int
	}{{five, 6}, {five, 6}, {five, 5}, {[]string{"2025-07-01", "2025-07-31"}, 2}}
	for wi, w := range btSweepTestGrid.Windows {
		for ci := range btSweepTestGrid.Cutoffs {
			c := rep.M7.cell(wi, ci)
			var days []string
			for _, d := range c.Days {
				days = append(days, d.Day)
			}
			if !slices.Equal(days, want[wi].days) || c.Additions.Read != want[wi].read {
				t.Errorf("window %s: rows on %v and %d additions read, want %v and %d", w.Name, days, c.Additions.Read,
					want[wi].days, want[wi].read)
			}
		}
	}
}

// TestBacktestSweepValueAtACutoffSatisfiesC4: a LEV value exactly at a cutoff
// of the grid satisfies C4, and the next value below it does not.
func TestBacktestSweepValueAtACutoffSatisfiesC4(t *testing.T) {
	for _, c := range btSweepGrid.Cutoffs {
		at, below := c, math.Nextafter(c, 0)
		if !btMeetsLEV(&at, c) || btMeetsLEV(&below, c) {
			t.Errorf("cutoff %.2f: C4 does not hold at the cutoff, or holds just below it", c)
		}
	}
}

func btGroups(c4, c4Added, notC2, notC2Added, all, allAdded int) []btM3Group {
	return []btM3Group{
		{btGroupC4.Name, c4, c4Added}, {btGroupC4NotC2.Name, notC2, notC2Added}, {btGroupAll.Name, all, allAdded},
	}
}

// TestBacktestSweepM7HandCounts asserts items 1 to 5 of M7 for the cell of the
// LEV cutoff 0.02 and the window of 14 days, computed by hand. A single file
// at EPSS e gives e/30, so C4 holds with one file at e of 0.60 or more. On
// 2025-04-01 the window holds two files: B (1 - 0.97^2), C, D (1 - (1 -
// 0.5/30)^2) and E satisfy C4, A (0.01) and G do not. From 2025-05-01 the
// window holds one file: B, C and E satisfy C4, D (0.0167) does not.
func TestBacktestSweepM7HandCounts(t *testing.T) {
	rep, out := btRunSweepFixture(t)
	c := rep.M7.cell(2, 0)
	if c.Cutoff != 0.02 || c.Window != "14" {
		t.Fatalf("cell %v %s, want 0.02 and the window of 14 days", c.Cutoff, c.Window)
	}
	// Item 2 on 2025-04-01: E is listed; A, B and D are added by 2025-06-30.
	// On 2025-05-01: A and E are listed; B, C and D are added by 2025-07-30.
	want := []btM7Day{
		{"2025-04-01", 6, 4, 2, btGroups(3, 2, 2, 2, 5, 3)},
		{"2025-05-01", 6, 3, 1, btGroups(2, 2, 1, 1, 4, 3)},
		{"2025-06-01", 7, 3, 1, nil},
		{"2025-07-01", 7, 3, 1, nil},
		{"2025-07-31", 7, 3, 1, nil},
	}
	if !reflect.DeepEqual(c.Days, want) {
		t.Errorf("items 1 and 2 = %+v, want %+v", c.Days, want)
	}
	// Item 3. B and D are added within the horizon of both days, so the
	// distinct CVEs added are C4 {B, C, D}, C4 and not C2 {B, D} and All {A,
	// B, C, D}: 3, 2 and 4 against the summed counts 4, 3 and 6.
	var wantSummed []btM7Summed
	for gi, g := range btGroups(5, 4, 3, 3, 9, 6) {
		wantSummed = append(wantSummed, btM7Summed{btM3Group: g, DistinctAdded: []int{3, 2, 4}[gi]})
	}
	if c.SummedDays != 2 || !reflect.DeepEqual(c.Summed, wantSummed) {
		t.Errorf("item 3 over %d days = %+v, want %+v", c.SummedDays, c.Summed, wantSummed)
	}
	// Item 4: A has no row; D (0.0167), H (no EPSS row) and F (no file in the
	// window) fail; B (0.03) satisfies C4; C (no file in the window) has C2.
	if c.Additions != (btM7Additions{Read: 5, LEV: 1, C2OrLEV: 2}) {
		t.Errorf("item 4 = %+v", c.Additions)
	}
	// Item 5 on 2025-07-31: A, B, C, D, E and F are listed with an EPSS row.
	if c.Catalog == nil || *c.Catalog != (btM7Catalog{WithEPSS: 6, LEV: 3}) {
		t.Errorf("item 5 = %+v", c.Catalog)
	}
	m7 := btRenderM7(rep.M7)
	for _, line := range []string{
		"| Summed over 2 snapshot days | C4 and not C2 | 3 | 3 | 1.0000 | 1.5000 |\n",
		"Distinct CVEs behind the summed count added: C4 3, C4 and not C2 2, All 4.\n",
		"| 0.02 | 14 days | 0.4286 | 0.1429 | 0.5000 | 3 | 3 | 1.5000 | 5 | 0.2000 | 0.4000 |\n",
	} {
		if !strings.Contains(m7, line) {
			t.Errorf("M7 lacks the line %q", line)
		}
	}
	var rec btSweepRecord
	btReadJSON(t, filepath.Join(out, btSweepJSON), &rec)
	if !reflect.DeepEqual(rec.Cells, rep.M7.Cells) || !reflect.DeepEqual(rec.Grid, btSweepTestGrid) || rec.D1 != "2025-07-31" {
		t.Errorf("%s does not hold the printed cells", btSweepJSON)
	}
}

// btRecordedSweepRows are the summary rows of M7 for the LEV cutoffs 0.10 and
// 0.50 with the window all and for the LEV cutoff 0.50 with the window of 365
// days, as the recorded run printed them. They are the three published rules.
// The three lines of distinct counts are those of the same three cells, in the
// same order, and hold the published 29, 9 and 7 distinct CVEs.
var btRecordedSweepRows = []string{
	"| 0.10 | all | 0.3559 | 0.3060 | 0.9436 | 886962 | 61 | 0.7043 | 542 | 0.2048 | 0.2103 |\n",
	"| 0.50 | all | 0.1024 | 0.0542 | 0.8254 | 176043 | 19 | 1.1053 | 542 | 0.1365 | 0.1642 |\n",
	"| 0.50 | 365 days | 0.0737 | 0.0263 | 0.7937 | 87526 | 15 | 2.0319 | 293 | 0.1024 | 0.1263 |\n",
	"Distinct CVEs behind the summed count added: C4 103, C4 and not C2 29, All 239.\n",
	"Distinct CVEs behind the summed count added: C4 73, C4 and not C2 9, All 239.\n",
	"Distinct CVEs behind the summed count added: C4 31, C4 and not C2 7, All 101.\n",
}

// btSamePeriodRow is one row of Table 40 of the fit record: the groups C4 and
// not C2 and All of one cell, summed over the snapshot days of one period.
type btSamePeriodRow struct {
	cutoff                float64
	window                string
	sixDays               bool // the 6 snapshot days of the window of 365 days, else every day with a row
	days                  int
	levOnly, levOnlyAdded int
	all, allAdded         int
	lift                  string
}

// btSamePeriodRows are the three published rules over their own snapshot
// days, and the two rules over every stored day also over the 6 snapshot days
// of the rule of 0.50 over 365 days.
var btSamePeriodRows = []btSamePeriodRow{
	{0.10, btWindowAll, false, 18, 886962, 61, 5571301, 544, "0.7043"},
	{0.10, btWindowAll, true, 6, 457751, 26, 2051140, 173, "0.6734"},
	{0.50, btWindowAll, false, 18, 176043, 19, 5571301, 544, "1.1053"},
	{0.50, btWindowAll, true, 6, 109577, 15, 2051140, 173, "1.6230"},
	{0.50, "365", true, 6, 87526, 15, 2051140, 173, "2.0319"},
}

// btRecordCell returns the cell of a LEV cutoff and a window of a sweep record.
func btRecordCell(t *testing.T, rec *btSweepRecord, cutoff float64, window string) *btM7Cell {
	t.Helper()
	for i := range rec.Cells {
		if c := &rec.Cells[i]; c.Cutoff == cutoff && c.Window == window {
			return c
		}
	}
	t.Fatalf("%s holds no cell of the LEV cutoff %.2f and the window %s", btSweepJSON, cutoff, window)
	return nil
}

// btHorizonDays returns the snapshot days of a cell that have horizon groups.
func btHorizonDays(c *btM7Cell) []string {
	var days []string
	for _, d := range c.Days {
		if d.Horizon != nil {
			days = append(days, d.Day)
		}
	}
	return days
}

// btSumHorizon sums the horizon groups of a cell over the named snapshot days.
func btSumHorizon(c *btM7Cell, days []string) []btM3Group {
	sum := btM7Groups()
	for _, d := range c.Days {
		if !slices.Contains(days, d.Day) {
			continue
		}
		for gi, g := range d.Horizon {
			sum[gi].CVEs += g.CVEs
			sum[gi].Added += g.Added
		}
	}
	return sum
}

// TestBacktestSweepSamePeriodRows sums the per-day horizon groups of the
// committed sweep file over the snapshot days of each row and holds the five
// rows of btSamePeriodRows, so that the published comparison of the three
// rules over the same 6 snapshot days is recomputed from the record.
func TestBacktestSweepSamePeriodRows(t *testing.T) {
	var rec btSweepRecord
	btReadJSON(t, filepath.Join(study5SheetDataDir, btSweepJSON), &rec)
	six := btHorizonDays(btRecordCell(t, &rec, 0.50, "365"))
	if len(six) != 6 {
		t.Fatalf("the cell of 0.50 and 365 days has horizon groups on %v, want 6 snapshot days", six)
	}
	if len(btSamePeriodRows) < 5 {
		t.Fatalf("btSamePeriodRows holds %d rows, want the 5 rows of Table 40", len(btSamePeriodRows))
	}
	for _, want := range btSamePeriodRows {
		c := btRecordCell(t, &rec, want.cutoff, want.window)
		days := btHorizonDays(c)
		if want.sixDays {
			days = six
		}
		g := btSumHorizon(c, days)
		got := btSamePeriodRow{want.cutoff, want.window, want.sixDays, len(days), g[1].CVEs, g[1].Added, g[2].CVEs,
			g[2].Added, btLift(g[1], g[2])}
		if got != want {
			t.Errorf("same-period row %+v, want %+v", got, want)
		}
	}
}

// TestBacktestSweepRecordRecomputes reads the committed sweep file of the
// recorded run and holds its grid equal to the grid of -sweep, and the printed
// summary rows of the three published rules equal to what the file recomputes.
func TestBacktestSweepRecordRecomputes(t *testing.T) {
	var rec btSweepRecord
	btReadJSON(t, filepath.Join(study5SheetDataDir, btSweepJSON), &rec)
	cells := len(btSweepGrid.Windows) * len(btSweepGrid.Cutoffs)
	if !reflect.DeepEqual(rec.Grid, btSweepGrid) || len(rec.Cells) != cells {
		t.Fatalf("%s holds the grid %+v and %d cells, want the grid of -sweep and %d cells", btSweepJSON, rec.Grid,
			len(rec.Cells), cells)
	}
	d1, err := btParseDay(rec.D1)
	if err != nil {
		t.Fatal(err)
	}
	m7 := btRenderM7(&btSweep{Grid: rec.Grid, Cells: rec.Cells, d1: d1})
	for _, row := range btRecordedSweepRows {
		if !strings.Contains(m7, row) {
			t.Errorf("M7 from %s lacks the printed row %q", btSweepJSON, row)
		}
	}
}

// btDossierFile is the exploitability dossier, and btDossierFloor the count
// of review figures that btDossierPatterns find in it today. A dossier that
// loses a sentence falls below the floor, and a walk that finds nothing does
// not pass.
var btDossierFile = filepath.Join(publicDossierDir, "exploitability.md")

const btDossierFloor = 17

// btDossierPattern finds review figures in the text of a dossier. Group n of
// the expression holds the figure of keys[n-1].
type btDossierPattern struct {
	re   *regexp.Regexp
	keys []string
}

// btDossierPatterns match the sentences of the dossier in a text whose runs
// of white space are one space each. The expressions hold no backslash,
// because the check of the published tree reads a backslash as a path
// separator: a digit is [0-9] and a full stop is [.].
var btDossierPatterns = []btDossierPattern{
	{regexp.MustCompile(`held for ([0-9]+[.][0-9])% of scored CVEs under that rule`), []string{"share 0.10 all"}},
	{regexp.MustCompile(`and for ([0-9]+[.][0-9])% under the rule of 0[.]50 over the last 365 days`),
		[]string{"share 0.50 365"}},
	{regexp.MustCompile(`over the ([0-9]+) snapshot days from`), []string{"snapshot days"}},
	{regexp.MustCompile(`at ([0-9]+[.][0-9]+) times the rate of all scored CVEs under the rule of 0[.]10 over every stored day`),
		[]string{"lift 0.10 all"}},
	{regexp.MustCompile(`at ([0-9]+[.][0-9]+) times under the rule of 0[.]50 over every stored day`),
		[]string{"lift 0.50 all"}},
	{regexp.MustCompile(`at ([0-9]+[.][0-9]+) times under the rule of 0[.]50 over the last 365 days`),
		[]string{"lift 0.50 365"}},
	{regexp.MustCompile(`The two rules at 0[.]50 hold the same ([0-9]+) counted listings`), []string{"listings"}},
	{regexp.MustCompile(`which are ([0-9]+) distinct CVEs, counted ([0-9]+) times over the ([0-9]+) snapshot days`),
		[]string{"distinct", "listings", "snapshot days"}},
	{regexp.MustCompile(`come from ([0-9]+) snapshot days and ([0-9]+) counted KEV listings`),
		[]string{"snapshot days", "listings"}},
	{regexp.MustCompile(`measured ([0-9]+[.][0-9])% of the KEV catalog at the LEV condition of 0[.]10 over every stored day, ` +
		`and ([0-9]+[.][0-9])% at 0[.]50 over the last 365 days`), []string{"kev 0.10 all", "kev 0.50 365"}},
}

// btPrinted rounds a value that an M7 table prints, times scale, to the
// decimals that the dossiers print.
func btPrinted(t *testing.T, printed string, scale float64, decimals int) string {
	t.Helper()
	v, err := strconv.ParseFloat(printed, 64)
	if err != nil {
		t.Fatalf("the printed value %q: %v", printed, err)
	}
	return strconv.FormatFloat(v*scale, 'f', decimals, 64)
}

// btDossierFigures returns the review figures that the exploitability
// dossier states, computed from the committed sweep file as the M7 summary
// rows and Table 40 compute them. The shares are those of D1. The lifts and
// the counted listings are those of the snapshot days of the published rule.
func btDossierFigures(t *testing.T, rec *btSweepRecord) map[string]string {
	t.Helper()
	all50, pub := btRecordCell(t, rec, 0.50, btWindowAll), btRecordCell(t, rec, 0.50, btPublishedWindow.Name)
	cells := map[string]*btM7Cell{"0.10 all": btRecordCell(t, rec, 0.10, btWindowAll), "0.50 all": all50, "0.50 365": pub}
	six := btHorizonDays(pub)
	if pub.SummedDays != len(six) {
		t.Fatalf("the published rule sums %d snapshot days and has horizon groups on %d", pub.SummedDays, len(six))
	}
	listings := btSumHorizon(pub, six)[1].Added
	if other := btSumHorizon(all50, six)[1].Added; other != listings {
		t.Errorf("the two rules at 0.50 hold %d and %d counted listings, the dossier states one count", other, listings)
	}
	figures := map[string]string{
		"snapshot days": strconv.Itoa(len(six)),
		"listings":      strconv.Itoa(listings),
		"distinct":      strconv.Itoa(pub.Summed[1].DistinctAdded),
	}
	for key, c := range cells {
		g := btSumHorizon(c, six)
		figures["lift "+key] = btPrinted(t, btLift(g[1], g[2]), 1, 2)
		if key == "0.50 all" {
			continue
		}
		d := c.onDay(rec.D1)
		if d == nil || c.Catalog == nil {
			t.Fatalf("the cell %s has no row or no catalog on D1 %s", key, rec.D1)
		}
		figures["share "+key] = btPrinted(t, btShare(d.LEV, d.WithEPSS), 100, 1)
		figures["kev "+key] = btPrinted(t, btShare(c.Catalog.LEV, c.Catalog.WithEPSS), 100, 1)
	}
	return figures
}

// TestBacktestSweepDossierFigures reads the review figures of the
// exploitability dossier and holds each equal to the figure that the
// committed sweep file recomputes, so that a dossier that states another
// figure than the record, or that loses a sentence, fails.
func TestBacktestSweepDossierFigures(t *testing.T) {
	var rec btSweepRecord
	btReadJSON(t, filepath.Join(study5SheetDataDir, btSweepJSON), &rec)
	figures := btDossierFigures(t, &rec)
	raw, err := os.ReadFile(btDossierFile)
	if err != nil {
		t.Fatalf("read %s: %v", btDossierFile, err)
	}
	text, found := strings.Join(strings.Fields(string(raw)), " "), 0
	for _, p := range btDossierPatterns {
		for _, m := range p.re.FindAllStringSubmatch(text, -1) {
			for gi, key := range p.keys {
				found++
				if got, want := m[gi+1], figures[key]; got != want {
					t.Errorf("%s states %s %s in %q, %s gives %s", btDossierFile, key, got, m[0], btSweepJSON, want)
				}
			}
		}
	}
	if found < btDossierFloor {
		t.Errorf("%s: %d review figures found, want at least %d", btDossierFile, found, btDossierFloor)
	}
}

// TestBacktestSweepAllAtTheBaseCutoffEqualsC4: the cell of the LEV cutoff 0.10
// and the window all is condition C4 of M1 and M2, CVE by CVE on each snapshot
// day and on the read of each KEV addition, and the pass releases every base sum.
func TestBacktestSweepAllAtTheBaseCutoffEqualsC4(t *testing.T) {
	d0, err := btParseDay(btD0Date)
	if err != nil {
		t.Fatal(err)
	}
	in, err := btLoadInputs(btSweepFixture(t), d0)
	if err != nil {
		t.Fatal(err)
	}
	d1 := d0
	for d := range in.epss {
		d1 = max(d1, d)
	}
	adds, queries := btKEVAdditions(in, d0, d1)
	snapDays := btSnapshotDays(d0, d1)
	st := &btState{in: in, index: map[string]int{}}
	sw := btNewSweep(btSweepTestGrid, in.kev, d0, d1, adds, snapDays)
	compared := 0
	st.endOfDay = func(d int) {
		if slices.Contains(snapDays, d) {
			for i, cve := range st.cves {
				lev := btWindowLEV(st.logSum, sw.base(d, btSweepTestGrid.Windows[0]), i)
				if got, want := btMeetsLEV(&lev, btBaseCutoffs.LEV), st.flags(i, d, btBaseCutoffs).lev; got != want {
					t.Errorf("%s on %s: C4 with the window all %v, C4 %v", cve, btFormatDay(d), got, want)
				}
				compared++
			}
		}
		sw.endOfDay(st, d)
	}
	rep := &btReport{}
	if _, err := btPass(st, rep, d0, d1, adds, queries, snapDays); err != nil {
		t.Fatal(err)
	}
	sw.finish()
	if compared != 33 || len(sw.saved) != 0 || len(sw.need) != 0 {
		t.Errorf("compared %d CVE days (want 33); base sums kept after the pass: %d", compared, len(sw.saved))
	}
	cell := sw.cell(0, 1)
	for k, s := range rep.Snapshots {
		if d := cell.Days[k]; d.WithEPSS != s.M2.WithEPSS || d.LEV != s.M2.LEV || d.LEVNotC2 != s.M2.LEVNotPercentile {
			t.Errorf("%s: item 1 %+v, M2 %+v", s.Day, d, s.M2)
		}
	}
	for ai, a := range adds {
		r, got := a.Reads[len(a.Reads)-1], sw.reads[ai][0]
		if r.K != btSweepLead || (got == nil) != (r.LEV == nil) || (got != nil && *got != *r.LEV) {
			t.Errorf("%s: LEV value of the window all %v, M1 read k=%d %v", a.CVE, btDeref(got), r.K, btDeref(r.LEV))
		}
	}
	m1 := btComputeM1(adds, btSweepLead, btBaseCutoffs)
	if cell.Additions != (btM7Additions{Read: m1.Additions, LEV: m1.Rows[2].Count, C2OrLEV: m1.Rows[3].Count}) {
		t.Errorf("item 4 = %+v, M1 at k=%d: %d additions, C4 %d, C2 or C4 %d", cell.Additions, btSweepLead,
			m1.Additions, m1.Rows[2].Count, m1.Rows[3].Count)
	}
}
