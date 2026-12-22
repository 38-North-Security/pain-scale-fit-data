package main

// This file holds the measurement of the conversion of a CVSS v4.0 base vector
// to a CVSS v3.1 base vector by the rule of Table 6a: the rule, the reader of
// the NVD feeds that pairs a v4.0 metric with a v3.1 metric of the same
// source, the figures of each group of pairs, the record and the printed
// report. It imports the Go standard library only, and it reads local copies
// of the public NVD feeds through the bounded reader of the backtest.

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// cvRecordJSON is the file that the subcommand conversion writes.
const cvRecordJSON = "conversion_measurement.json"

// cvLargest is the count of sources in the group of the largest sources.
const cvLargest = 2

// cvSourceNVD is the source value of the NVD in the feeds. The record counts
// the pairs of this source apart, because the NVD assigned both of their
// vectors.
const cvSourceNVD = "nvd@nist.gov"

// The names of the three groups of pairs, in the order of the record.
const (
	cvGroupEvery   = "Every pair"
	cvGroupLargest = "Two largest sources"
	cvGroupOther   = "Other sources"
)

// cvPairRule is the rule of the pair selection, as the record states it.
const cvPairRule = "The pair of a CVE joins the first cvssMetricV40 entry, in the order of its list, that has a " +
	"cvssMetricV31 entry with the same source to the first such cvssMetricV31 entry, in the order of its list, " +
	"where a cvssMetricV40 entry counts when its vector holds the 11 base metrics with values of the CVSS v4.0 " +
	"specification and a cvssMetricV31 entry counts when its vector holds the 8 base metrics and its cvssData " +
	"states a baseScore."

// cvImpactRule is the rule of the last conversion row of Table 6a, as the
// record states it.
const cvImpactRule = "The CVSS v3.1 metrics C, I and A take the three values of one system: the system with more " +
	"High values among its three impact metrics, the system with more Low values when the counts of High values " +
	"are equal, and the vulnerable system when both counts are equal."

// cvImpactValues are the values of a CVSS v4.0 impact metric.
var cvImpactValues = []string{"H", "L", "N"}

// cvV40Values holds the values of the CVSS v4.0 specification for each of the
// 11 base metrics that the rule reads.
var cvV40Values = map[string][]string{
	"AV": {"N", "A", "L", "P"},
	"AC": {"L", "H"},
	"AT": {"N", "P"},
	"PR": {"N", "L", "H"},
	"UI": {"N", "P", "A"},
	"VC": cvImpactValues,
	"VI": cvImpactValues,
	"VA": cvImpactValues,
	"SC": cvImpactValues,
	"SI": cvImpactValues,
	"SA": cvImpactValues,
}

// The impact metrics of the vulnerable system and of the subsequent system, in
// the order C, I and A.
var (
	cvVulnerable = [3]string{"VC", "VI", "VA"}
	cvSubsequent = [3]string{"SC", "SI", "SA"}
)

// cvV31Order is the order of the base metrics in a CVSS v3.1 vector.
var cvV31Order = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}

// cvAssumedTenths holds, in tenths, the base score of the assumed vector of
// Table 6 for each severity that a CVSS v4.0 metric can state. The critical
// assumed vector rule is not applied, because it reads facts of an asset.
var cvAssumedTenths = map[string]int{
	"CRITICAL": 91,
	"HIGH":     75,
	"MEDIUM":   53,
	"LOW":      37,
}

// cvSplitVector reads the metrics of a vector string split on "/". The first
// element is the prefix and is not read, an element without ":" is skipped,
// and the first occurrence of a metric applies.
func cvSplitVector(s string) map[string]string {
	parts := strings.Split(s, "/")
	m := make(map[string]string, len(parts))
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if _, seen := m[k]; ok && !seen {
			m[k] = v
		}
	}
	return m
}

// cvParseV40 returns the metrics of a CVSS v4.0 vector, or false when one of
// the 11 base metrics is absent or holds a value outside the specification.
func cvParseV40(s string) (map[string]string, bool) {
	m := cvSplitVector(s)
	for k, allowed := range cvV40Values {
		if !slices.Contains(allowed, m[k]) {
			return nil, false
		}
	}
	return m, true
}

// cvParseV31 returns the metrics of a CVSS v3.1 vector, or false when one of
// the 8 base metrics is absent or holds a value outside the specification.
func cvParseV31(s string) (map[string]string, bool) {
	m := cvSplitVector(s)
	for k, allowed := range study5Allowed {
		if _, ok := allowed[m[k]]; !ok {
			return nil, false
		}
	}
	return m, true
}

// cvCount returns the count of the impact metrics of one system that hold value.
func cvCount(v4 map[string]string, system [3]string, value string) int {
	n := 0
	for _, k := range system {
		if v4[k] == value {
			n++
		}
	}
	return n
}

// cvImpactSystem returns the impact metrics of the system whose three values
// the converted vector takes, by the last row of Table 6a.
func cvImpactSystem(v4 map[string]string) [3]string {
	vh, sh := cvCount(v4, cvVulnerable, "H"), cvCount(v4, cvSubsequent, "H")
	if sh > vh || (sh == vh && cvCount(v4, cvSubsequent, "L") > cvCount(v4, cvVulnerable, "L")) {
		return cvSubsequent
	}
	return cvVulnerable
}

// cvConvert converts the base metrics of a CVSS v4.0 vector to the eight base
// metrics of a CVSS v3.1 vector by the rule of Table 6a.
func cvConvert(v4 map[string]string) map[string]string {
	ac := "L"
	if v4["AC"] == "H" || v4["AT"] == "P" {
		ac = "H"
	}
	ui := "R"
	if v4["UI"] == "N" {
		ui = "N"
	}
	scope := "U"
	if v4["SC"] != "N" || v4["SI"] != "N" || v4["SA"] != "N" {
		scope = "C"
	}
	sys := cvImpactSystem(v4)
	return map[string]string{
		"AV": v4["AV"], "AC": ac, "PR": v4["PR"], "UI": ui, "S": scope,
		"C": v4[sys[0]], "I": v4[sys[1]], "A": v4[sys[2]],
	}
}

// cvFormatV31 writes the eight base metrics as a CVSS v3.1 vector string.
func cvFormatV31(m map[string]string) string {
	parts := make([]string, 0, len(cvV31Order)+1)
	parts = append(parts, study5CVSS31)
	for _, k := range cvV31Order {
		parts = append(parts, k+":"+m[k])
	}
	return strings.Join(parts, "/")
}

// cvTenths returns a score as a count of whole tenths.
func cvTenths(x float64) int {
	return int(math.Round(x * 10))
}

// cvBand returns the band of the CVSS v3.1 qualitative severity rating scale
// of a score in tenths: 0 None, 1 Low, 2 Medium, 3 High and 4 Critical.
func cvBand(tenths int) int {
	switch {
	case tenths == 0:
		return 0
	case tenths < 40:
		return 1
	case tenths < 70:
		return 2
	case tenths < 90:
		return 3
	}
	return 4
}

// cvFigures holds the counts of a group of pairs. A share or a mean is not
// stored. The report derives each from the counts.
type cvFigures struct {
	Pairs              int `json:"pairs"`
	Equal              int `json:"equal"`
	AbsDiffTenths      int `json:"abs_diff_tenths"`
	OtherBand          int `json:"other_band"`
	LowerBand          int `json:"lower_band"`
	HigherBand         int `json:"higher_band"`
	ConvertedZero      int `json:"converted_zero"`
	ZeroPublishedAbove int `json:"converted_zero_published_above_zero"`
}

// add counts one pair from its converted score and its published score, both
// in tenths.
func (f *cvFigures) add(converted, published int) {
	f.Pairs++
	if converted == published {
		f.Equal++
	}
	f.AbsDiffTenths += max(converted-published, published-converted)
	cb, pb := cvBand(converted), cvBand(published)
	if cb != pb {
		f.OtherBand++
	}
	if cb < pb {
		f.LowerBand++
	}
	if cb > pb {
		f.HigherBand++
	}
	if converted == 0 {
		f.ConvertedZero++
		if published > 0 {
			f.ZeroPublishedAbove++
		}
	}
}

// merge adds the counts of g.
func (f *cvFigures) merge(g cvFigures) {
	f.Pairs += g.Pairs
	f.Equal += g.Equal
	f.AbsDiffTenths += g.AbsDiffTenths
	f.OtherBand += g.OtherBand
	f.LowerBand += g.LowerBand
	f.HigherBand += g.HigherBand
	f.ConvertedZero += g.ConvertedZero
	f.ZeroPublishedAbove += g.ZeroPublishedAbove
}

// cvGroup is one group of pairs of the record.
type cvGroup struct {
	Name    string    `json:"name"`
	Sources int       `json:"sources"`
	Figures cvFigures `json:"figures"`
}

// cvSourceCount is one source of the feeds and its count of pairs.
type cvSourceCount struct {
	Source string `json:"source"`
	Pairs  int    `json:"pairs"`
}

// cvSubstitute holds the assumed-vector substitute: its figures, the figures
// of the ruled conversion on the same pairs, and the count of pairs whose
// CVSS v4.0 metric states no severity that the substitute reads.
type cvSubstitute struct {
	NoSeverity int       `json:"no_severity"`
	Substitute cvFigures `json:"substitute"`
	Conversion cvFigures `json:"conversion"`
}

// cvFeed is one NVD feed as the record lists it: its name, size and SHA-256,
// and the timestamp that the feed states at its top level.
type cvFeed struct {
	btInputFile
	Timestamp string `json:"timestamp"`
}

// cvRecord is the record that the subcommand conversion writes.
type cvRecord struct {
	Feeds            []cvFeed        `json:"feeds"`
	PairRule         string          `json:"pair_rule"`
	ImpactRule       string          `json:"impact_rule"`
	Groups           []cvGroup       `json:"groups"`
	Largest          []cvSourceCount `json:"largest"`
	Substitute       cvSubstitute    `json:"substitute"`
	PublishedDiffers int             `json:"published_differs"`
	NVD              cvSourceCount   `json:"nvd"`
}

// cvNVDMetric is one CVSS metric of an NVD 2.0 record, with the fields that
// the measurement reads.
type cvNVDMetric struct {
	Source   string `json:"source"`
	CVSSData struct {
		VectorString string   `json:"vectorString"`
		BaseScore    *float64 `json:"baseScore"`
		BaseSeverity string   `json:"baseSeverity"`
	} `json:"cvssData"`
}

// cvNVDRecord holds the fields of an NVD 2.0 record that the measurement reads.
type cvNVDRecord struct {
	CVE struct {
		ID      string `json:"id"`
		Metrics struct {
			V40 []cvNVDMetric `json:"cvssMetricV40"`
			V31 []cvNVDMetric `json:"cvssMetricV31"`
		} `json:"metrics"`
	} `json:"cve"`
}

// cvPair is the pair of one CVE.
type cvPair struct {
	source    string
	v40       map[string]string
	severity  string
	published float64
	v31       map[string]string
}

// cvPairOf returns the pair of one record by the rule cvPairRule states, or
// false when the record has no pair.
func cvPairOf(rec *cvNVDRecord) (cvPair, bool) {
	var usable []cvPair
	for _, m := range rec.CVE.Metrics.V31 {
		if v31, ok := cvParseV31(m.CVSSData.VectorString); ok && m.CVSSData.BaseScore != nil {
			usable = append(usable, cvPair{source: m.Source, published: *m.CVSSData.BaseScore, v31: v31})
		}
	}
	for _, m := range rec.CVE.Metrics.V40 {
		v40, ok := cvParseV40(m.CVSSData.VectorString)
		if !ok {
			continue
		}
		for _, p := range usable {
			if p.source == m.Source {
				p.v40, p.severity = v40, m.CVSSData.BaseSeverity
				return p, true
			}
		}
	}
	return cvPair{}, false
}

// cvMeasure accumulates the counts of the pairs, so that no pair is held after
// it is counted.
type cvMeasure struct {
	bySource         map[string]*cvFigures
	substitute       cvFigures
	subset           cvFigures
	noSeverity       int
	publishedDiffers int
}

// add counts one pair: the ruled conversion in the group of its source, the
// assumed-vector substitute and the ruled conversion on the pairs with a
// severity, and the diagnostic of the published score.
func (m *cvMeasure) add(p cvPair) {
	converted := cvTenths(study5BaseScore(cvConvert(p.v40)))
	published := cvTenths(p.published)
	f := m.bySource[p.source]
	if f == nil {
		f = &cvFigures{}
		m.bySource[p.source] = f
	}
	f.add(converted, published)
	if assumed, ok := cvAssumedTenths[p.severity]; ok {
		m.substitute.add(assumed, published)
		m.subset.add(converted, published)
	} else {
		m.noSeverity++
	}
	if cvTenths(study5BaseScore(p.v31)) != published {
		m.publishedDiffers++
	}
}

// record orders the sources by their count of pairs, a tie by the source value
// in ascending order, and forms the three groups.
func (m *cvMeasure) record(feeds []cvFeed) *cvRecord {
	sources := make([]cvSourceCount, 0, len(m.bySource))
	for s, f := range m.bySource {
		sources = append(sources, cvSourceCount{Source: s, Pairs: f.Pairs})
	}
	sort.Slice(sources, func(i, j int) bool {
		if sources[i].Pairs != sources[j].Pairs {
			return sources[i].Pairs > sources[j].Pairs
		}
		return sources[i].Source < sources[j].Source
	})
	n := min(cvLargest, len(sources))
	var every, largest, other cvFigures
	for i, s := range sources {
		f := *m.bySource[s.Source]
		every.merge(f)
		if i < n {
			largest.merge(f)
		} else {
			other.merge(f)
		}
	}
	rec := &cvRecord{Feeds: feeds, PairRule: cvPairRule, ImpactRule: cvImpactRule, PublishedDiffers: m.publishedDiffers}
	rec.Groups = []cvGroup{
		{Name: cvGroupEvery, Sources: len(sources), Figures: every},
		{Name: cvGroupLargest, Sources: n, Figures: largest},
		{Name: cvGroupOther, Sources: len(sources) - n, Figures: other},
	}
	rec.Largest = sources[:n]
	rec.Substitute = cvSubstitute{NoSeverity: m.noSeverity, Substitute: m.substitute, Conversion: m.subset}
	rec.NVD = cvSourceCount{Source: cvSourceNVD}
	if f := m.bySource[cvSourceNVD]; f != nil {
		rec.NVD.Pairs = f.Pairs
	}
	return rec
}

// cvReadFeed streams one NVD 2.0 feed through the bounded reader, hands each
// CVE record to visit and returns the timestamp that the feed states at its
// top level. A decoded record is not kept after visit returns. A feed with no
// record or no timestamp, or one that decompresses to more than maxBytes, is
// an error.
func cvReadFeed(r io.Reader, maxBytes int64, visit func(*cvNVDRecord)) (string, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return "", err
	}
	body := btBound(gz, maxBytes)
	dec := json.NewDecoder(body)
	var stamp string
	records := 0
	err = cvEachKey(dec, func(key string) error {
		switch key {
		case "timestamp":
			return dec.Decode(&stamp)
		case "vulnerabilities":
			n, rerr := cvEachRecord(dec, visit)
			records += n
			return rerr
		}
		var skip json.RawMessage
		return dec.Decode(&skip)
	})
	switch {
	case err != nil:
		return "", err
	case records == 0:
		return "", errors.New("the feed holds no CVE record")
	case stamp == "":
		return "", errors.New("the feed states no timestamp")
	}
	// Reading to the end checks the gzip checksum of the whole feed.
	if _, err := io.Copy(io.Discard, body); err != nil {
		return "", err
	}
	return stamp, gz.Close()
}

// cvEachKey reads one JSON object and calls value for each of its keys. value
// reads the value of the key.
func cvEachKey(dec *json.Decoder, value func(string) error) error {
	if err := btExpectDelim(dec, '{'); err != nil {
		return err
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("expected a key of the feed object, found %v", tok)
		}
		if err := value(key); err != nil {
			return err
		}
	}
	return btExpectDelim(dec, '}')
}

// cvEachRecord decodes the records of the vulnerabilities array one at a time.
func cvEachRecord(dec *json.Decoder, visit func(*cvNVDRecord)) (int, error) {
	if err := btExpectDelim(dec, '['); err != nil {
		return 0, err
	}
	n := 0
	for dec.More() {
		var rec cvNVDRecord
		if err := dec.Decode(&rec); err != nil {
			return n, fmt.Errorf("record %d: %w", n+1, err)
		}
		if rec.CVE.ID == "" {
			return n, fmt.Errorf("record %d has no CVE id", n+1)
		}
		visit(&rec)
		n++
	}
	return n, btExpectDelim(dec, ']')
}

// cvMeasureFeeds reads the NVD feeds of the inputs directory in ascending file
// name and returns the record. The first record of a CVE is counted, so that a
// CVE gives at most one pair. Feeds that give no pair are an error, so that no
// record of zero pairs is written. Nothing is written into the inputs
// directory.
func cvMeasureFeeds(dir string) (*cvRecord, error) {
	names, _, err := btListNVD(dir)
	if err != nil {
		return nil, err
	}
	m := &cvMeasure{bySource: map[string]*cvFigures{}}
	seen := map[string]bool{}
	visit := func(rec *cvNVDRecord) {
		if seen[rec.CVE.ID] {
			return
		}
		seen[rec.CVE.ID] = true
		if p, ok := cvPairOf(rec); ok {
			m.add(p)
		}
	}
	feeds := make([]cvFeed, 0, len(names))
	for _, name := range names {
		var stamp string
		read := func(r io.Reader) error {
			var err error
			stamp, err = cvReadFeed(r, btMaxNVDFeedBytes, visit)
			return err
		}
		f, err := btReadInput(dir, name, read)
		if err != nil {
			return nil, err
		}
		feeds = append(feeds, cvFeed{btInputFile: f, Timestamp: stamp})
	}
	if len(m.bySource) == 0 {
		return nil, fmt.Errorf("the %d feeds give no pair", len(feeds))
	}
	return m.record(feeds), nil
}

// The columns of the figures of a group of pairs in the printed report.
const (
	cvFigureHead = "Pairs | Equal score | Mean absolute difference | Another band | Lower band | Higher band | " +
		"Converted 0.0 | Converted 0.0, published above 0.0"
	cvFigureRule = "---|---|---|---|---|---|---|---"
)

// cvShare writes x/n as a percentage with one decimal, or n/a when n is zero.
func cvShare(x, n int) string {
	if n == 0 {
		return btNoValue
	}
	return fmt.Sprintf("%.1f%%", 100*float64(x)/float64(n))
}

// cvMean writes the mean absolute difference in points with three decimals,
// or n/a when n is zero.
func cvMean(tenths, n int) string {
	if n == 0 {
		return btNoValue
	}
	return fmt.Sprintf("%.3f", float64(tenths)/10/float64(n))
}

// cvFigureCells writes the cells of one group: each count, with the share of
// the pairs for the equal score and for each band count.
func cvFigureCells(f cvFigures) string {
	return fmt.Sprintf("%d | %d (%s) | %s | %d (%s) | %d (%s) | %d (%s) | %d | %d", f.Pairs,
		f.Equal, cvShare(f.Equal, f.Pairs), cvMean(f.AbsDiffTenths, f.Pairs),
		f.OtherBand, cvShare(f.OtherBand, f.Pairs), f.LowerBand, cvShare(f.LowerBand, f.Pairs),
		f.HigherBand, cvShare(f.HigherBand, f.Pairs), f.ConvertedZero, f.ZeroPublishedAbove)
}

// cvStampRange returns the earliest and the latest timestamp of the feeds.
func cvStampRange(feeds []cvFeed) (earliest, latest string) {
	if len(feeds) == 0 {
		return btNoValue, btNoValue
	}
	earliest, latest = feeds[0].Timestamp, feeds[0].Timestamp
	for _, f := range feeds[1:] {
		earliest = min(earliest, f.Timestamp)
		latest = max(latest, f.Timestamp)
	}
	return earliest, latest
}

// cvRenderReport writes the printed report of one record as Markdown. It reads
// the record only, so the report of the committed record can be rendered again.
func cvRenderReport(rec *cvRecord) string {
	var b strings.Builder
	b.WriteString("# Conversion of a CVSS v4.0 Base Vector to a CVSS v3.1 Base Vector\n\n")
	b.WriteString(rec.PairRule + "\n\n" + rec.ImpactRule + "\n\n")
	b.WriteString("Scores are compared in whole tenths. The bands are those of the CVSS v3.1 qualitative " +
		"severity rating scale.\n\n")
	earliest, latest := cvStampRange(rec.Feeds)
	fmt.Fprintf(&b, "NVD feeds read: %d. Earliest feed timestamp: %s. Latest feed timestamp: %s.\n\n",
		len(rec.Feeds), earliest, latest)
	b.WriteString("| Group | Sources | " + cvFigureHead + " |\n|---|---|" + cvFigureRule + "|\n")
	for _, g := range rec.Groups {
		fmt.Fprintf(&b, "| %s | %d | %s |\n", g.Name, g.Sources, cvFigureCells(g.Figures))
	}
	b.WriteString("\n| Rank | Source | Pairs |\n|---|---|---|\n")
	for i, s := range rec.Largest {
		fmt.Fprintf(&b, "| %d | %s | %d |\n", i+1, s.Source, s.Pairs)
	}
	fmt.Fprintf(&b, "\nPairs whose source is the NVD (%s): %d.\n", rec.NVD.Source, rec.NVD.Pairs)
	cvRenderSubstitute(&b, rec)
	return b.String()
}

// cvRenderSubstitute writes the section of the assumed-vector substitute and
// the diagnostic count.
func cvRenderSubstitute(b *strings.Builder, rec *cvRecord) {
	s := rec.Substitute
	b.WriteString("\n## Assumed-Vector Substitute\n\nA pair whose CVSS v4.0 metric states the severity CRITICAL, " +
		"HIGH, MEDIUM or LOW takes the base score of the assumed vector of Table 6 for that severity: 9.1, 7.5, " +
		"5.3 or 3.7. The critical assumed vector rule is not applied, because it reads facts of an asset.\n\n")
	b.WriteString("| Score | " + cvFigureHead + " |\n|---|" + cvFigureRule + "|\n")
	fmt.Fprintf(b, "| Assumed vector | %s |\n| Ruled conversion | %s |\n", cvFigureCells(s.Substitute),
		cvFigureCells(s.Conversion))
	fmt.Fprintf(b, "\nPairs with no such severity: %d.\n", s.NoSeverity)
	every := 0
	if len(rec.Groups) > 0 {
		every = rec.Groups[0].Figures.Pairs
	}
	fmt.Fprintf(b, "\n## Diagnostic\n\nPairs whose published CVSS v3.1 score differs from the base score of the "+
		"published CVSS v3.1 vector: %d of %d.\n", rec.PublishedDiffers, every)
}

// cmdConversion runs the subcommand "conversion -inputs DIR -out DIR".
func cmdConversion(args []string) error {
	fs := flag.NewFlagSet("conversion", flag.ContinueOnError)
	inputs := fs.String("inputs", "", "directory that holds the nvd input directory, which is read and not written")
	out := fs.String("out", "", "directory for "+cvRecordJSON)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inputs == "" || *out == "" {
		return errors.New("conversion needs -inputs DIR and -out DIR")
	}
	start := time.Now()
	rec, err := cvMeasureFeeds(*inputs)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		return err
	}
	if err := btWriteJSON(filepath.Join(*out, cvRecordJSON), rec, true); err != nil {
		return err
	}
	fmt.Print(cvRenderReport(rec))
	fmt.Printf("\nRun time: %s\n", time.Since(start).Round(time.Second))
	return nil
}
