package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The CVEs of the hand-computed example. Each has one role.
const (
	btCVEA = "CVE-2025-0001" // the LEV value of three days at 0.30; KEV addition; no condition
	btCVEB = "CVE-2025-0002" // EPSS 1.0 every day: C4 and not C2; v2 vector only; KEV addition
	btCVEC = "CVE-2025-0003" // EPSS percentile of exactly 0.95; v3.0 Primary low-friction vector; KEV addition
	btCVED = "CVE-2025-0004" // first scored inside the window; v3.1 Secondary low-friction vector; KEV addition
	btCVEE = "CVE-2025-0005" // in the KEV catalog with no EPSS row; v3.1 Primary low-friction vector
	btCVEF = "CVE-2025-0006" // KEV entry before the additions window; v3.0 Primary wins over v3.1 Secondary
	btCVEG = "CVE-2025-0007" // v3.1 Primary wins over a low-friction v3.0 Primary
	btCVEH = "CVE-2025-0008" // first scored on 2025-04-01; v3.0 Secondary low-friction vector; C3 alone
)

// The low-friction vectors of the fixtures. They live here, not in the parity
// test, because the public export copies this file and not the parity test.
const (
	btLowFriction31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	btLowFriction30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
)

func btWriteFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func btGzip(t *testing.T, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func btEPSSContent(model, day string, rows []string) string {
	return "#model_version:" + model + ",score_date:" + day + "T12:55:00Z\ncve,epss,percentile\n" +
		strings.Join(rows, "\n") + "\n"
}

func btMetric(typ, vector string) string {
	return `{"source":"nvd@nist.gov","type":"` + typ + `","cvssData":{"vectorString":"` + vector + `"}}`
}

func btRecord(id, metrics string) string {
	return `{"cve":{"id":"` + id + `","published":"2025-01-01T00:00:00","metrics":{` + metrics + `}}}`
}

// btFixture writes the inputs directory of the hand-computed example. Six
// EPSS files cover 2025-03-17 to 2025-06-30, with 2025-03-19 and every other
// day without a file missing, and the model version changes on 2025-05-01.
func btFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	base := []string{
		btCVEA + ",0.30000,0.50000", btCVEB + ",1.00000,0.80000", btCVEC + ",0.01000,0.95000",
		btCVEF + ",0.00100,0.10000", btCVEG + ",0.00200,0.20000",
	}
	withH := append(append([]string{}, base...), btCVEH+",0.00300,0.30000")
	withD := append(append([]string{}, withH...), btCVED+",0.50000,0.97000")
	for _, f := range []struct {
		day, model string
		rows       []string
	}{
		{"2025-03-17", "v2025.03.14", base},
		{"2025-03-18", "v2025.03.14", base},
		{"2025-03-20", "v2025.03.14", base},
		{"2025-04-01", "v2025.03.14", withH},
		{"2025-05-01", "v2025.04.28", withD},
		{"2025-06-30", "v2025.04.28", withD},
	} {
		btWriteFile(t, filepath.Join(dir, "epss", "epss_scores-"+f.day+".csv.gz"),
			btGzip(t, btEPSSContent(f.model, f.day, f.rows)))
	}
	kev := `{"title":"Known Exploited Vulnerabilities Catalog","count":6,"vulnerabilities":[` +
		`{"cveID":"` + btCVEA + `","dateAdded":"2025-04-20","dueDate":"2025-05-11"},` +
		`{"cveID":"` + btCVEB + `","dateAdded":"2025-06-25","dueDate":"2025-07-16"},` +
		`{"cveID":"` + btCVEC + `","dateAdded":"2025-06-15","dueDate":"2025-07-06"},` +
		`{"cveID":"` + btCVED + `","dateAdded":"2025-05-10","dueDate":"2025-05-31"},` +
		`{"cveID":"` + btCVEE + `","dateAdded":"2025-05-20","dueDate":"2025-06-10"},` +
		`{"cveID":"` + btCVEF + `","dateAdded":"2025-04-10","dueDate":"2025-05-01"}]}`
	btWriteFile(t, filepath.Join(dir, "kev", "known_exploited_vulnerabilities.json"), []byte(kev))
	records := []string{
		btRecord(btCVEA, `"cvssMetricV31":[`+btMetric("Primary", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")+`]`),
		btRecord(btCVEB, `"cvssMetricV2":[`+btMetric("Primary", strings.Join([]string{"AV:N", "AC:L", "Au:N", "C:P", "I:P", "A:P"}, "/"))+`]`),
		btRecord(btCVEC, `"cvssMetricV30":[`+btMetric("Primary", btLowFriction30)+`]`),
		btRecord(btCVED, `"cvssMetricV31":[`+btMetric("Secondary", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L")+
			`,`+btMetric("Secondary", "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L")+`]`),
		btRecord(btCVEE, `"cvssMetricV31":[`+btMetric("Primary", btLowFriction31)+`]`),
		btRecord(btCVEF, `"cvssMetricV31":[`+btMetric("Secondary", btLowFriction31)+`],"cvssMetricV30":[`+
			btMetric("Primary", "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H")+`]`),
		btRecord(btCVEG, `"cvssMetricV31":[`+btMetric("Primary", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H")+
			`],"cvssMetricV30":[`+btMetric("Primary", btLowFriction30)+`]`),
		btRecord(btCVEH, `"cvssMetricV30":[`+btMetric("Secondary", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")+`]`),
	}
	feed := `{"resultsPerPage":8,"startIndex":0,"totalResults":8,"format":"NVD_CVE","version":"2.0",` +
		`"timestamp":"2025-07-01T00:00:00.000","vulnerabilities":[` + strings.Join(records, ",") + `]}`
	btWriteFile(t, filepath.Join(dir, "nvd", "nvdcve-2.0-2025.json.gz"), btGzip(t, feed))
	return dir
}

func btRunFixture(t *testing.T) (*btReport, string) {
	t.Helper()
	out := t.TempDir()
	rep, err := btRun(btFixture(t), out, nil)
	if err != nil {
		t.Fatal(err)
	}
	return rep, out
}

func btAdditionOf(t *testing.T, rep *btReport, cve string) btAddition {
	t.Helper()
	for _, a := range rep.Additions {
		if a.CVE == cve {
			return a
		}
	}
	t.Fatalf("no KEV addition %s", cve)
	return btAddition{}
}

// TestBacktestLEVHandExample: three days at EPSS 0.30 give the LEV value
// 1 - 0.99^3, read 30 days before the KEV listing of 2025-04-20.
func TestBacktestLEVHandExample(t *testing.T) {
	rep, _ := btRunFixture(t)
	r := btAdditionOf(t, rep, btCVEA).Reads[2]
	want := 1 - math.Pow(0.99, 3)
	if r.K != 30 || r.Day != "2025-03-21" || r.LEV == nil || math.Abs(*r.LEV-want) > 1e-12 {
		t.Fatalf("read k=%d on %s: LEV value %v, want %.12f", r.K, r.Day, btDeref(r.LEV), want)
	}
	if r.Percentile == nil || *r.Percentile != 0.5 {
		t.Errorf("EPSS percentile %v, want 0.5", btDeref(r.Percentile))
	}
}

func btDeref(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}

// TestBacktestWindowAndInputs covers the window, the missing days, the model
// version change, the order of the four vector sources and the input record.
func TestBacktestWindowAndInputs(t *testing.T) {
	rep, out := btRunFixture(t)
	if got := btFormatDay(rep.D0) + " " + btFormatDay(rep.D1); got != "2025-03-17 2025-06-30" {
		t.Errorf("D0 D1 = %s", got)
	}
	if rep.EPSSFiles != 6 || len(rep.Missing) != 100 || btFormatDay(rep.Missing[0]) != "2025-03-19" ||
		btFormatDay(rep.Missing[1]) != "2025-03-21" || btFormatDay(rep.Missing[99]) != "2025-06-29" {
		t.Errorf("files %d, missing days %d starting %s", rep.EPSSFiles, len(rep.Missing), btDayList(rep.Missing[:2]))
	}
	wantChange := []btModelChange{{Day: "2025-05-01", From: "v2025.03.14", To: "v2025.04.28"}}
	if !reflect.DeepEqual(rep.ModelChanges, wantChange) {
		t.Errorf("model changes = %+v", rep.ModelChanges)
	}
	wantSources := []btSourceCount{
		{btSourceV31Primary, 3}, {btSourceV30Primary, 2}, {btSourceV31Secondary, 1}, {btSourceV30Secondary, 1},
		{"no vector", 1},
	}
	if !reflect.DeepEqual(rep.VectorSources, wantSources) {
		t.Errorf("vector sources = %+v", rep.VectorSources)
	}
	// The counts above hold F under v3.0 Primary and G under v3.1 Primary. D
	// takes the first of its two v3.1 Secondary metrics, and B has no vector.
	if r := btAdditionOf(t, rep, btCVED).Reads[0]; r.VectorSource != btSourceV31Secondary ||
		r.Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L" {
		t.Errorf("D vector %q from %q", r.Vector, r.VectorSource)
	}
	if r := btAdditionOf(t, rep, btCVEB).Reads[0]; r.Vector != "" || r.VectorSource != "" {
		t.Errorf("B vector %q from %q, want none", r.Vector, r.VectorSource)
	}
	var rec btInputsRecord
	btReadJSON(t, filepath.Join(out, btInputsJSON), &rec)
	if len(rec.Files) != 8 || rec.Files[0].Name != "epss/epss_scores-2025-03-17.csv.gz" ||
		rec.Files[0].ModelVersion != "v2025.03.14" || rec.Files[0].ScoreDate != "2025-03-17T12:55:00Z" ||
		rec.Files[6].Name != btKEVFile || rec.Files[7].Name != "nvd/nvdcve-2.0-2025.json.gz" ||
		len(rec.Files[7].SHA256) != 64 || rec.Files[7].Size == 0 {
		t.Errorf("input record = %+v", rec.Files)
	}
}

func btReadJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(b, []byte("}\n")) {
		t.Errorf("%s does not end with a line feed", filepath.Base(path))
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

// TestBacktestM1 asserts each cell of M1, and that the KEV additions file
// carries what M1 read.
func TestBacktestM1(t *testing.T) {
	rep, out := btRunFixture(t)
	order := []string{btCVEA, btCVED, btCVEE, btCVEC, btCVEB}
	for i, a := range rep.Additions {
		if a.CVE != order[i] {
			t.Fatalf("addition %d is %s, want %s (F is listed before D0 plus 30 days)", i, a.CVE, order[i])
		}
	}
	if len(rep.Additions) != len(order) {
		t.Fatalf("%d additions, want %d", len(rep.Additions), len(order))
	}
	d := btAdditionOf(t, rep, btCVED)
	if d.Reads[2].Percentile != nil || d.Reads[0].Percentile == nil || *d.Reads[0].Percentile != 0.97 {
		t.Errorf("D: k=30 percentile %v (want absent), k=1 percentile %v (want 0.97)",
			btDeref(d.Reads[2].Percentile), btDeref(d.Reads[0].Percentile))
	}
	for _, r := range btAdditionOf(t, rep, btCVEE).Reads {
		if r.Percentile != nil || r.LEV != nil {
			t.Errorf("E has no EPSS row, read k=%d gave %v %v", r.K, btDeref(r.Percentile), btDeref(r.LEV))
		}
	}
	// Rows in the order C2, C3, C4, C2 or C4, any, C3 alone, none: {count, count with an EPSS row}.
	near := [][2]int{{2, 2}, {3, 2}, {1, 1}, {3, 3}, {4, 3}, {1, 0}, {1, 1}}
	want := map[int]struct {
		withEPSS int
		rows     [][2]int
	}{
		1:  {4, near},
		7:  {4, near},
		30: {3, [][2]int{{1, 1}, {3, 1}, {1, 1}, {2, 2}, {4, 2}, {2, 0}, {1, 1}}},
	}
	for _, m := range rep.M1 {
		w := want[m.K]
		if m.Additions != 5 || m.WithEPSS != w.withEPSS {
			t.Errorf("k=%d: additions %d with EPSS %d, want 5 and %d", m.K, m.Additions, m.WithEPSS, w.withEPSS)
		}
		for i, r := range m.Rows {
			if got := [2]int{r.Count, r.CountWithEPSS}; got != w.rows[i] {
				t.Errorf("k=%d %s: %v, want %v", m.K, r.Group, got, w.rows[i])
			}
		}
	}
	m30 := btRenderM1(rep.M1[2])
	if !strings.Contains(m30, "| C2 | 1 | 0.2000 | 0.0362 to 0.6245 | 1 | 0.3333 |\n") {
		t.Errorf("M1 k=30 table lacks the C2 row with its Wilson interval:\n%s", m30)
	}
	var rec btAdditionsRecord
	btReadJSON(t, filepath.Join(out, btAdditionsJSON), &rec)
	for i, k := range btLeadDays {
		if got := btComputeM1(rec.Additions, k, btBaseCutoffs); !reflect.DeepEqual(got, rep.M1[i]) {
			t.Errorf("k=%d: M1 from %s = %+v, printed %+v", k, btAdditionsJSON, got, rep.M1[i])
		}
	}
}

// TestBacktestSnapshots asserts each cell of M2, M3, M4 and M6, the cutoffs
// of M5 that move a count, and that the snapshots file holds them.
func TestBacktestSnapshots(t *testing.T) {
	rep, out := btRunFixture(t)
	wantM2 := map[string]btM2{
		"2025-04-01": {6, 0, 1, 2, 1, 1, 2, 3, 1, 1},
		"2025-05-01": {7, 2, 2, 3, 1, 1, 3, 4, 1, 1},
		"2025-06-01": {7, 3, 2, 3, 1, 1, 3, 4, 1, 1},
		"2025-06-30": {7, 5, 2, 3, 1, 1, 3, 4, 1, 1},
	}
	wantM4 := map[string]btM4{
		"2025-04-01": {},
		"2025-05-01": {2, 2, 0, 0, 0, 0},
		"2025-06-01": {4, 3, 0, 1, 1, 1},
		"2025-06-30": {6, 5, 1, 2, 2, 3},
	}
	if len(rep.Snapshots) != len(wantM2) {
		t.Fatalf("%d snapshot days, want %d", len(rep.Snapshots), len(wantM2))
	}
	for _, s := range rep.Snapshots {
		if s.M2 != wantM2[s.Day] {
			t.Errorf("M2 %s = %+v, want %+v", s.Day, s.M2, wantM2[s.Day])
		}
		if s.M4 != wantM4[s.Day] {
			t.Errorf("M4 %s = %+v, want %+v", s.Day, s.M4, wantM4[s.Day])
		}
		if (s.M3 != nil) != (s.Day == "2025-04-01") {
			t.Errorf("M3 %s present = %v; only 2025-04-01 plus 90 days is on or before D1", s.Day, s.M3 != nil)
		}
	}
	wantM3 := []btM3Group{
		{"C2", 1, 1}, {"C4", 1, 1}, {"C4 and not C2", 1, 1}, {"C3", 2, 1}, {"C3 alone", 1, 0},
		{"C2 or C4", 2, 2}, {"Any of C2, C3, C4", 3, 2}, {"None", 3, 2}, {"All", 6, 4},
	}
	if m3 := rep.Snapshots[0].M3; m3 == nil || !reflect.DeepEqual(m3.Groups, wantM3) {
		t.Errorf("M3 2025-04-01 = %+v", m3)
	}
	if rep.M6 != (btM6{CVEs: 1, ListedAfter: 1}) {
		t.Errorf("M6 = %+v, want B: C4 and not C2 from 2025-04-01, listed 2025-06-25", rep.M6)
	}
	// M5 on D1: at the LEV cutoff 0.05 A joins B in C4 (1 - 0.99^6), at 0.20 B leaves it
	// (1 - (29/30)^6); at the percentile cutoff 0.99 neither C (0.95) nor D (0.97) is in C2.
	wantM5 := map[btCutoffs][2]int{{0.90, 0.10}: {2, 1}, {0.99, 0.10}: {0, 1}, {0.95, 0.05}: {2, 2}, {0.95, 0.20}: {2, 0}}
	for _, m := range rep.M5M2 {
		if got := [2]int{m.M2.Percentile, m.M2.LEV}; got != wantM5[m.Cutoffs] {
			t.Errorf("M5 %+v: C2 and C4 = %v, want %v", m.Cutoffs, got, wantM5[m.Cutoffs])
		}
	}
	var rec btSnapshotsRecord
	btReadJSON(t, filepath.Join(out, btSnapshotsJSON), &rec)
	if !reflect.DeepEqual(rec.Snapshots, rep.Snapshots) || rec.M6 != rep.M6 || !reflect.DeepEqual(rec.M5M2, rep.M5M2) {
		t.Errorf("%s does not hold the printed counts", btSnapshotsJSON)
	}
}

// TestBacktestConditionsAtTheirCutoffs: a value at the cutoff satisfies the
// condition and an absent value satisfies none.
func TestBacktestConditionsAtTheirCutoffs(t *testing.T) {
	at, below := 0.10, 0.0999999
	if !btMeetsLEV(&at, 0.10) || btMeetsLEV(&below, 0.10) || btMeetsLEV(nil, 0.10) || btMeetsPercentile(nil, 0) {
		t.Error("a condition does not hold at its cutoff, holds below it, or holds on an absent value")
	}
	if lo, hi := btWilson(1, 5); math.Abs(lo-0.0362) > 5e-5 || math.Abs(hi-0.6245) > 5e-5 {
		t.Errorf("Wilson interval of 1/5 = %.4f to %.4f, want 0.0362 to 0.6245", lo, hi)
	}
}

// TestBacktestRefusesABadInput: a file that is absent, cannot be read or does
// not parse is an error that names the file, never a count of zero rows.
func TestBacktestRefusesABadInput(t *testing.T) {
	epss2 := filepath.Join("epss", "epss_scores-2025-03-18.csv.gz")
	cases := []struct {
		name, file, want string
		content          []byte // nil removes the file
	}{
		{"absent KEV catalog", btKEVFile, btKEVFile, nil},
		{"KEV catalog that does not parse", btKEVFile, btKEVFile, []byte(`{"vulnerabilities":[`)},
		{"KEV catalog with no entry", btKEVFile, btKEVFile, []byte(`{"vulnerabilities":[]}`)},
		{"EPSS file that is not gzip", epss2, "epss/epss_scores-2025-03-18.csv.gz", []byte("cve,epss\n")},
		{"EPSS file with no header", epss2, "line 2", btGzipString("#model_version:v1,score_date:x\nCVE-1,0.1,0.2\n")},
		{"EPSS file with no comment line", epss2, "line 1", btGzipString("cve,epss,percentile\nCVE-1,0.1,0.2\n")},
		{"EPSS row that does not parse", epss2, "line 4", btGzipString(btEPSSContent("v1", "x", []string{
			"CVE-1,0.1,0.2", "CVE-2,high,0.2"}))},
		{"EPSS file with no row", epss2, "no CVE row", btGzipString(btEPSSContent("v1", "x", nil))},
		{"EPSS file whose score date is another day", epss2,
			"score_date 2025-03-19T12:55:00Z is not on the day 2025-03-18 of the file name",
			btGzipString(btEPSSContent("v2025.03.14", "2025-03-19", []string{"CVE-1,0.1,0.2"}))},
		{"NVD feed that does not parse", "nvd/nvdcve-2.0-2025.json.gz", "nvd/nvdcve-2.0-2025.json.gz",
			btGzipString(`{"vulnerabilities":[{"cve":{"id":"CVE-1"}},`)},
		{"absent NVD feeds", "nvd/nvdcve-2.0-2025.json.gz", "NVD directory holds no", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := btFixture(t)
			path := filepath.Join(dir, filepath.FromSlash(c.file))
			if c.content == nil {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			} else {
				btWriteFile(t, path, c.content)
			}
			_, err := btRun(dir, t.TempDir(), nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want one that names %q", err, c.want)
			}
			if c.name != "absent NVD feeds" && !strings.Contains(err.Error(), filepath.ToSlash(c.file)) {
				t.Errorf("error %v does not name the file %s", err, c.file)
			}
		})
	}
}

// TestBacktestRefusesAStreamAboveItsMaximum: a file that decompresses to more
// than the maximum is an error that names the file, and a file that
// decompresses to exactly the maximum is read.
func TestBacktestRefusesAStreamAboveItsMaximum(t *testing.T) {
	feed := `{"vulnerabilities":[` + btRecord(btCVEA, "") + `]}`
	epss := btEPSSContent("v1", "2025-03-17", []string{btCVEA + ",0.10000,0.20000"})
	cases := []struct {
		name, file, content string
		parse               func(r io.Reader, maxBytes int64) error
	}{
		{"NVD feed", "nvd/nvdcve-2.0-2025.json.gz", feed, func(r io.Reader, m int64) error {
			return btParseNVDFeed(r, map[string]btVector{}, m)
		}},
		{"EPSS file", "epss/epss_scores-2025-03-17.csv.gz", epss, func(r io.Reader, m int64) error {
			_, _, err := btParseEPSS(r, m, func([]byte, float64, float64) {})
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			btWriteFile(t, filepath.Join(dir, filepath.FromSlash(c.file)), btGzip(t, c.content))
			read := func(maxBytes int64) error {
				_, err := btReadInput(dir, c.file, func(r io.Reader) error { return c.parse(r, maxBytes) })
				return err
			}
			size := int64(len(c.content))
			if err := read(size); err != nil {
				t.Fatalf("a stream of exactly the maximum of %d bytes: %v", size, err)
			}
			err := read(size - 1)
			if err == nil || !strings.Contains(err.Error(), c.file) || !strings.Contains(err.Error(), "exceeds the maximum") {
				t.Fatalf("a stream one byte above the maximum: error %v, want one that names %s and the maximum", err, c.file)
			}
		})
	}
}

func btGzipString(s string) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, werr := zw.Write([]byte(s))
	if err := zw.Close(); err != nil || werr != nil {
		panic("gzip of a test string")
	}
	return buf.Bytes()
}

// btRecordedM1K30 and btRecordedM2Last are the M1 table for k of 30 and the M2
// row of the last snapshot day as the recorded run printed them.
const (
	btRecordedM1K30 = `k = 30 days, EPSS percentile cutoff 0.95, LEV cutoff 0.10: 542 KEV additions, 227 with an EPSS row on or before the day read.

| Condition | Count | Share of all additions | Wilson 95% interval | Count with an EPSS row | Share of those with an EPSS row |
|---|---|---|---|---|---|
| C2 | 76 | 0.1402 | 0.1135 to 0.1720 | 76 | 0.3348 |
| C3 | 294 | 0.5424 | 0.5003 to 0.5839 | 112 | 0.4934 |
| C4 | 111 | 0.2048 | 0.1730 to 0.2408 | 111 | 0.4890 |
| C2 or C4 | 114 | 0.2103 | 0.1781 to 0.2466 | 114 | 0.5022 |
| Any of C2, C3, C4 | 347 | 0.6402 | 0.5990 to 0.6795 | 165 | 0.7269 |
| C3 alone | 233 | 0.4299 | 0.3888 to 0.4719 | 51 | 0.2247 |
| None | 195 | 0.3598 | 0.3205 to 0.4010 | 62 | 0.2731 |
`
	btRecordedM2Last = "| 2026-12-20 | 431890 | 1861 (0.0043) | 21569 (0.0499) | 103103 (0.2387) | 153710 (0.3559) " +
		"| 132174 (0.3060) | 153743 (0.3560) | 216309 (0.5008) | 62566 (0.1449) | 90942 (0.2106) |\n"
)

// TestBacktestRecordRecomputes reads the three committed backtest files of the
// recorded run and holds the printed M1 table for k of 30 and the printed M2
// row of the last snapshot day equal to what the files recompute.
func TestBacktestRecordRecomputes(t *testing.T) {
	var inputs btInputsRecord
	btReadJSON(t, filepath.Join(study5SheetDataDir, btInputsJSON), &inputs)
	epssFiles := 0
	for _, f := range inputs.Files {
		if len(f.SHA256) != 64 || f.Size == 0 {
			t.Errorf("input %s has size %d and SHA-256 %q", f.Name, f.Size, f.SHA256)
		}
		if strings.HasPrefix(f.Name, btEPSSDir+"/") {
			epssFiles++
			if f.ModelVersion == "" || f.ScoreDate == "" {
				t.Errorf("EPSS file %s lacks its model version or score date", f.Name)
			}
		}
	}
	if epssFiles != 644 || len(inputs.Files) != 644+1+25 {
		t.Errorf("%d input files with %d EPSS files, want 670 with 644", len(inputs.Files), epssFiles)
	}
	var adds btAdditionsRecord
	btReadJSON(t, filepath.Join(study5SheetDataDir, btAdditionsJSON), &adds)
	if got := btRenderM1(btComputeM1(adds.Additions, 30, btBaseCutoffs)); got != btRecordedM1K30 {
		t.Errorf("M1 for k of 30 from %s:\n%s\nprinted:\n%s", btAdditionsJSON, got, btRecordedM1K30)
	}
	var snaps btSnapshotsRecord
	btReadJSON(t, filepath.Join(study5SheetDataDir, btSnapshotsJSON), &snaps)
	last := snaps.Snapshots[len(snaps.Snapshots)-1]
	if last.Day != snaps.D1 {
		t.Fatalf("the last snapshot day is %s, D1 is %s", last.Day, snaps.D1)
	}
	if got := btRenderM2Row(last.Day, last.M2); got != btRecordedM2Last {
		t.Errorf("M2 of the last snapshot day from %s:\n%s\nprinted:\n%s", btSnapshotsJSON, got, btRecordedM2Last)
	}
}

// TestBacktestVectorCache: the second run reads the cache file and gives the
// same report, and a cache file that does not parse is an error that names it.
func TestBacktestVectorCache(t *testing.T) {
	dir := btFixture(t)
	first, err := btRun(dir, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(dir, filepath.FromSlash(btVectorCacheFile))
	if _, err := os.Stat(cache); err != nil {
		t.Fatalf("no cache file after the first run: %v", err)
	}
	second, err := btRun(dir, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if btRenderReport(first) != btRenderReport(second) {
		t.Error("the run on the cache file gives another report")
	}
	btWriteFile(t, cache, []byte("{"))
	if _, err := btRun(dir, t.TempDir(), nil); err == nil || !strings.Contains(err.Error(), btVectorCacheFile) {
		t.Fatalf("error %v, want one that names %s", err, btVectorCacheFile)
	}
}
