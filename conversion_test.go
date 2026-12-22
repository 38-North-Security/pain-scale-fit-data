package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// cvGoldenMin is the floor on the count of golden conversions, so that a
// golden file that lost its cases does not pass.
const cvGoldenMin = 14

// cvGolden is one golden conversion: a CVSS v4.0 vector, the CVSS v3.1 vector
// that Table 6a gives for it, computed by hand, and the base score of that
// vector.
type cvGolden struct {
	V40   string  `json:"v40"`
	V31   string  `json:"v31"`
	Score float64 `json:"score"`
}

func TestConversionGolden(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "conversion_golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []cvGolden
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < cvGoldenMin {
		t.Fatalf("the golden file holds %d conversions, and the floor is %d", len(cases), cvGoldenMin)
	}
	for _, c := range cases {
		v40, ok := cvParseV40(c.V40)
		if !ok {
			t.Errorf("%s is not a usable CVSS v4.0 vector", c.V40)
			continue
		}
		v31 := cvConvert(v40)
		if got := cvFormatV31(v31); got != c.V31 {
			t.Errorf("%s converts to %s, want %s", c.V40, got, c.V31)
		}
		if got := study5BaseScore(v31); cvTenths(got) != cvTenths(c.Score) {
			t.Errorf("%s scores %.1f, want %.1f", c.V40, got, c.Score)
		}
	}
}

// cvV40 builds a CVSS v4.0 vector from its metrics, given as one string with a
// space between two metrics.
func cvV40(metrics string) string {
	return strings.Join(append([]string{"CVSS:4.0"}, strings.Fields(metrics)...), "/")
}

// The CVSS v4.0 metrics, the CVSS v3.1 vectors and the timestamp of the built
// feed.
const (
	cvAllHigh    = "AV:N AC:L AT:N PR:N UI:N VC:H VI:H VA:H SC:N SI:N SA:N"
	cvNoImpact   = "AV:N AC:L AT:N PR:N UI:N VC:N VI:N VA:N SC:N SI:N SA:N"
	cvLowC       = "AV:N AC:L AT:N PR:N UI:N VC:L VI:N VA:N SC:N SI:N SA:N"
	cvLacksSA    = "AV:N AC:L AT:N PR:N UI:N VC:H VI:H VA:H SC:N SI:N"
	cvTestStamp  = "2026-12-20T03:00:00.000"
	cvTestHighC  = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
	cvTestLowC31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
)

func TestConversionParse(t *testing.T) {
	if _, ok := cvParseV40(cvV40(cvLacksSA)); ok {
		t.Error("a vector without SA is usable")
	}
	if _, ok := cvParseV40(cvV40(cvAllHigh + " UI:X")); !ok {
		t.Error("a repeated UI after a valid first UI makes the vector unusable, and the first occurrence applies")
	}
	if _, ok := cvParseV40(cvV40(strings.Replace(cvAllHigh, "UI:N", "UI:X", 1))); ok {
		t.Error("a vector with UI:X is usable")
	}
	if _, ok := cvParseV31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"); ok {
		t.Error("a CVSS v3.1 vector without A is usable")
	}
	if cvBand(0) != 0 || cvBand(1) != 1 || cvBand(39) != 1 || cvBand(40) != 2 || cvBand(69) != 2 ||
		cvBand(70) != 3 || cvBand(89) != 3 || cvBand(90) != 4 || cvBand(100) != 4 {
		t.Error("a band boundary of the CVSS v3.1 qualitative severity rating scale is wrong")
	}
}

// cvTestMetric is one metric entry of the built feed. A negative score states
// no baseScore, and an empty severity states no baseSeverity.
func cvTestMetric(source, vector string, score float64, severity string) map[string]any {
	data := map[string]any{"vectorString": vector}
	if score >= 0 {
		data["baseScore"] = score
	}
	if severity != "" {
		data["baseSeverity"] = severity
	}
	return map[string]any{"source": source, "type": "Primary", "cvssData": data}
}

// cvTestCVE is one record of the built feed.
func cvTestCVE(id string, v40, v31 []any) map[string]any {
	metrics := map[string]any{"cvssMetricV40": v40, "cvssMetricV31": v31}
	return map[string]any{"cve": map[string]any{"id": id, "metrics": metrics}}
}

// cvBuiltFeed writes the built feed into the nvd directory of a new inputs
// directory and returns that directory. Source bravo has three pairs, and
// alpha and charlie one each, so the tie of alpha and charlie is broken by the
// source value.
func cvBuiltFeed(t *testing.T) string {
	t.Helper()
	records := []any{
		// A same-source pair with an equal score.
		cvTestCVE("CVE-1", []any{cvTestMetric("alpha", cvV40(cvAllHigh), -1, "CRITICAL")},
			[]any{cvTestMetric("alpha", btLowFriction31, 9.8, "")}),
		// A v4.0 entry and a v3.1 entry of different sources: no pair.
		cvTestCVE("CVE-2", []any{cvTestMetric("alpha", cvV40(cvAllHigh), -1, "")},
			[]any{cvTestMetric("bravo", btLowFriction31, 9.8, "")}),
		// A v4.0 entry only: no pair.
		cvTestCVE("CVE-3", []any{cvTestMetric("alpha", cvV40(cvAllHigh), -1, "HIGH")}, nil),
		// A v4.0 entry without SA before a usable one: the usable one applies,
		// and the pair is in a lower band (5.3 against 7.5).
		cvTestCVE("CVE-4", []any{cvTestMetric("bravo", cvV40(cvLacksSA), -1, "CRITICAL"),
			cvTestMetric("bravo", cvV40(cvLowC), -1, "MEDIUM")},
			[]any{cvTestMetric("bravo", cvTestHighC, 7.5, "")}),
		// A pair in a higher band (9.8 against 7.5) with no baseSeverity.
		cvTestCVE("CVE-5", []any{cvTestMetric("bravo", cvV40(cvAllHigh), -1, "")},
			[]any{cvTestMetric("bravo", cvTestHighC, 7.5, "")}),
		// A converted score of 0.0 against a published 5.0, which differs from
		// the 5.3 of its own vector.
		cvTestCVE("CVE-6", []any{cvTestMetric("bravo", cvV40(cvNoImpact), -1, "LOW")},
			[]any{cvTestMetric("bravo", cvTestLowC31, 5.0, "")}),
		// A v3.1 entry without baseScore before a usable one of the same source.
		cvTestCVE("CVE-7", []any{cvTestMetric("charlie", cvV40(cvAllHigh), -1, "HIGH")},
			[]any{cvTestMetric("charlie", btLowFriction31, -1, ""), cvTestMetric("charlie", btLowFriction31, 9.8, "")}),
		// A second record of the same CVE, which is not counted.
		cvTestCVE("CVE-7", []any{cvTestMetric("charlie", cvV40(cvNoImpact), -1, "")},
			[]any{cvTestMetric("charlie", btLowFriction31, 9.8, "")}),
	}
	return cvWriteFeed(t, records)
}

// cvWriteFeed writes one feed of records into the nvd directory of a new
// inputs directory and returns that directory.
func cvWriteFeed(t *testing.T, records []any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"timestamp": cvTestStamp, "vulnerabilities": records})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	btWriteFile(t, filepath.Join(dir, "nvd", "nvdcve-2.0-2025.json.gz"), btGzip(t, string(b)))
	return dir
}

// TestConversionNoPairIsAnError holds a run on feeds that give no pair to an
// error, and holds the output directory empty, so that no record of zero pairs
// is written.
func TestConversionNoPairIsAnError(t *testing.T) {
	inputs := cvWriteFeed(t, []any{
		cvTestCVE("CVE-1", []any{cvTestMetric("alpha", cvV40(cvAllHigh), -1, "HIGH")},
			[]any{cvTestMetric("bravo", btLowFriction31, 9.8, "")}),
	})
	out := t.TempDir()
	err := cmdConversion([]string{"-inputs", inputs, "-out", out})
	if err == nil || !strings.Contains(err.Error(), "no pair") {
		t.Errorf("a run on feeds that give no pair: err = %v, want an error that names no pair", err)
	}
	if files := cvListFiles(t, out); len(files) != 0 {
		t.Errorf("a run on feeds that give no pair wrote %v", files)
	}
}

// TestConversionCountsTheNVDPairs holds the record to the count of the pairs
// whose source is the NVD: a pair of the NVD counts, and a CVSS v4.0 entry of
// the NVD without a CVSS v3.1 entry of the NVD does not. The printed report
// states the count on one line.
func TestConversionCountsTheNVDPairs(t *testing.T) {
	inputs := cvWriteFeed(t, []any{
		cvTestCVE("CVE-1", []any{cvTestMetric(cvSourceNVD, cvV40(cvAllHigh), -1, "CRITICAL")},
			[]any{cvTestMetric(cvSourceNVD, btLowFriction31, 9.8, "")}),
		cvTestCVE("CVE-2", []any{cvTestMetric(cvSourceNVD, cvV40(cvAllHigh), -1, "CRITICAL")},
			[]any{cvTestMetric("alpha", btLowFriction31, 9.8, "")}),
		cvTestCVE("CVE-3", []any{cvTestMetric("alpha", cvV40(cvAllHigh), -1, "CRITICAL")},
			[]any{cvTestMetric("alpha", btLowFriction31, 9.8, "")}),
	})
	rec, err := cvMeasureFeeds(inputs)
	if err != nil {
		t.Fatal(err)
	}
	if want := (cvSourceCount{Source: cvSourceNVD, Pairs: 1}); rec.NVD != want || rec.Groups[0].Figures.Pairs != 2 {
		t.Errorf("the NVD = %+v of %d pairs, want %+v of 2", rec.NVD, rec.Groups[0].Figures.Pairs, want)
	}
	if line := "Pairs whose source is the NVD (nvd@nist.gov): 1."; !strings.Contains(cvRenderReport(rec), "\n"+line+"\n") {
		t.Errorf("the printed report lacks the line %q", line)
	}
}

// cvListFiles returns every entry of dir and of its directories, which is the
// depth of the inputs directory.
func cvListFiles(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	for _, pattern := range []string{"*", filepath.Join("*", "*")} {
		m, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	return files
}

func TestConversionMeasureBuiltFeed(t *testing.T) {
	if err := cmdConversion(nil); err == nil || !strings.Contains(err.Error(), "needs -inputs DIR and -out DIR") {
		t.Errorf("no flags: err = %v", err)
	}
	inputs := cvBuiltFeed(t)
	before := cvListFiles(t, inputs)
	out := t.TempDir()
	if err := cmdConversion([]string{"-inputs", inputs, "-out", out}); err != nil {
		t.Fatal(err)
	}
	if after := cvListFiles(t, inputs); !slices.Equal(before, after) {
		t.Errorf("the run changed the files of the inputs directory: %v, then %v", before, after)
	}
	var rec cvRecord
	btReadJSON(t, filepath.Join(out, cvRecordJSON), &rec)
	if len(rec.Feeds) != 1 || rec.Feeds[0].Name != "nvd/nvdcve-2.0-2025.json.gz" ||
		len(rec.Feeds[0].SHA256) != 64 || rec.Feeds[0].Size == 0 || rec.Feeds[0].Timestamp != cvTestStamp {
		t.Errorf("feeds = %+v", rec.Feeds)
	}
	want := []cvGroup{
		{Name: cvGroupEvery, Sources: 3, Figures: cvFigures{Pairs: 5, Equal: 2, AbsDiffTenths: 95, OtherBand: 3,
			LowerBand: 2, HigherBand: 1, ConvertedZero: 1, ZeroPublishedAbove: 1}},
		{Name: cvGroupLargest, Sources: 2, Figures: cvFigures{Pairs: 4, Equal: 1, AbsDiffTenths: 95, OtherBand: 3,
			LowerBand: 2, HigherBand: 1, ConvertedZero: 1, ZeroPublishedAbove: 1}},
		{Name: cvGroupOther, Sources: 1, Figures: cvFigures{Pairs: 1, Equal: 1}},
	}
	if !slices.Equal(rec.Groups, want) {
		t.Errorf("groups = %+v, want %+v", rec.Groups, want)
	}
	if wantLargest := []cvSourceCount{{"bravo", 3}, {"alpha", 1}}; !slices.Equal(rec.Largest, wantLargest) {
		t.Errorf("largest = %+v, want %+v", rec.Largest, wantLargest)
	}
	wantSub := cvSubstitute{
		NoSeverity: 1,
		Substitute: cvFigures{Pairs: 4, AbsDiffTenths: 65, OtherBand: 3, LowerBand: 3},
		Conversion: cvFigures{Pairs: 4, Equal: 2, AbsDiffTenths: 72, OtherBand: 2, LowerBand: 2, ConvertedZero: 1,
			ZeroPublishedAbove: 1},
	}
	if rec.Substitute != wantSub {
		t.Errorf("substitute = %+v, want %+v", rec.Substitute, wantSub)
	}
	if rec.PublishedDiffers != 1 || rec.PairRule != cvPairRule || rec.ImpactRule != cvImpactRule ||
		rec.NVD != (cvSourceCount{Source: cvSourceNVD}) {
		t.Errorf("published differs = %d, pair rule %q, impact rule %q, the NVD %+v", rec.PublishedDiffers,
			rec.PairRule, rec.ImpactRule, rec.NVD)
	}
}

func TestConversionFeedRefusals(t *testing.T) {
	cases := []struct{ name, feed, want string }{
		{"no timestamp", `{"vulnerabilities":[{"cve":{"id":"CVE-1"}}]}`, "states no timestamp"},
		{"no record", `{"timestamp":"x","vulnerabilities":[]}`, "holds no CVE record"},
		{"record without an id", `{"timestamp":"x","vulnerabilities":[{"cve":{}}]}`, "has no CVE id"},
		{"not an object", `[]`, "expected"},
	}
	for _, c := range cases {
		_, err := cvReadFeed(bytes.NewReader(btGzip(t, c.feed)), btMaxNVDFeedBytes, func(*cvNVDRecord) {})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
	if _, err := cvReadFeed(strings.NewReader("plain"), btMaxNVDFeedBytes, func(*cvNVDRecord) {}); err == nil {
		t.Error("a feed that is not gzip is read")
	}
}

// cvHex64 is the shape of a SHA-256 in the record.
var cvHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// cvCheckGroup holds each count of a group at most its count of pairs, and the
// band counts consistent with each other.
func cvCheckGroup(t *testing.T, name string, f cvFigures) {
	t.Helper()
	for _, n := range []int{f.Equal, f.OtherBand, f.LowerBand, f.HigherBand, f.ConvertedZero} {
		if n < 0 || n > f.Pairs {
			t.Errorf("%s: a count %d is outside 0 to %d pairs: %+v", name, n, f.Pairs, f)
		}
	}
	if f.LowerBand+f.HigherBand != f.OtherBand || f.ZeroPublishedAbove > f.ConvertedZero {
		t.Errorf("%s: the band or zero counts disagree: %+v", name, f)
	}
}

func TestConversionCommittedRecord(t *testing.T) {
	var rec cvRecord
	btReadJSON(t, filepath.Join(study5SheetDataDir, cvRecordJSON), &rec)
	if len(rec.Groups) != 3 {
		t.Fatalf("the record holds %d groups, want 3", len(rec.Groups))
	}
	every, largest, other := rec.Groups[0], rec.Groups[1], rec.Groups[2]
	sum := largest.Figures
	sum.merge(other.Figures)
	if sum != every.Figures || largest.Sources+other.Sources != every.Sources || largest.Sources != len(rec.Largest) {
		t.Errorf("the groups do not add up: %+v", rec.Groups)
	}
	pairs := 0
	for _, s := range rec.Largest {
		pairs += s.Pairs
	}
	if pairs != largest.Figures.Pairs {
		t.Errorf("the largest sources hold %d pairs, and their group %d", pairs, largest.Figures.Pairs)
	}
	for _, g := range rec.Groups {
		cvCheckGroup(t, g.Name, g.Figures)
	}
	s := rec.Substitute
	cvCheckGroup(t, "substitute", s.Substitute)
	cvCheckGroup(t, "conversion on the substitute pairs", s.Conversion)
	if s.Substitute.Pairs != s.Conversion.Pairs || s.Substitute.Pairs+s.NoSeverity != every.Figures.Pairs ||
		rec.PublishedDiffers > every.Figures.Pairs {
		t.Errorf("the substitute or the diagnostic disagrees with the pairs: %+v, %d", s, rec.PublishedDiffers)
	}
	if rec.NVD.Source != cvSourceNVD || rec.NVD.Pairs < 0 || rec.NVD.Pairs > every.Figures.Pairs {
		t.Errorf("the NVD %+v names another source or a count outside 0 to %d pairs", rec.NVD, every.Figures.Pairs)
	}
	if len(rec.Feeds) != 25 {
		t.Errorf("the record lists %d feeds, want 25", len(rec.Feeds))
	}
	for _, f := range rec.Feeds {
		if !cvHex64.MatchString(f.SHA256) || f.Timestamp == "" {
			t.Errorf("feed %s has the SHA-256 %q and the timestamp %q", f.Name, f.SHA256, f.Timestamp)
		}
	}
	var row string
	for _, l := range strings.Split(cvRenderReport(&rec), "\n") {
		if strings.HasPrefix(l, "| "+cvGroupEvery+" |") {
			row = l
		}
	}
	for _, want := range []string{"(91.1%)", "| 0.113 |", "(4.4%)", "(2.2%)"} {
		if !strings.Contains(row, want) {
			t.Errorf("the row of every pair %q lacks %q", row, want)
		}
	}
}
