package main

// This file holds the readers of the backtest of the exploitability test: the
// daily EPSS files, the KEV catalog and the NVD feeds, each read from a local
// copy of the public file. It imports the Go standard library only, so that it
// can be published with the fit data, and it holds no network code.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	btDateLayout      = "2006-01-02"
	btEPSSDir         = "epss"
	btNVDDir          = "nvd"
	btKEVFile         = "kev/known_exploited_vulnerabilities.json"
	btVectorCacheFile = "nvd/vectors.cache.json"
	btEPSSHeader      = "cve,epss,percentile"
	btSecondsPerDay   = 86400
	// btNoDay is the KEV day of a CVE that the KEV catalog does not hold, and
	// the first snapshot day of a CVE that no snapshot day has marked.
	btNoDay = math.MaxInt
)

// The maximum decompressed size of one input file. The largest NVD feed read
// for the backtest decompresses to 687508844 bytes (the feed of 2026) and the
// largest daily EPSS file to 13151397 bytes, so each maximum leaves a margin
// of about six and about twenty times. A larger stream is refused, so that a
// malformed or hostile archive cannot expand without limit.
const (
	btMaxNVDFeedBytes  int64 = 4 << 30
	btMaxEPSSFileBytes int64 = 256 << 20
)

// btBoundedReader passes the bytes of a decompressed stream through and
// returns an error once the stream exceeds max bytes.
type btBoundedReader struct {
	r   io.Reader
	n   int64
	max int64
}

func btBound(r io.Reader, maxBytes int64) *btBoundedReader {
	return &btBoundedReader{r: io.LimitReader(r, maxBytes+1), max: maxBytes}
}

func (b *btBoundedReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.n += int64(n)
	if b.n > b.max {
		return 0, fmt.Errorf("the decompressed stream exceeds the maximum of %d bytes", b.max)
	}
	return n, err
}

// The four sources of the vector of a CVE, in the order the backtest reads them.
const (
	btSourceV31Primary   = "cvssMetricV31 Primary"
	btSourceV30Primary   = "cvssMetricV30 Primary"
	btSourceV31Secondary = "cvssMetricV31 Secondary"
	btSourceV30Secondary = "cvssMetricV30 Secondary"
)

var (
	btEPSSName  = regexp.MustCompile(`^epss_scores-([0-9]{4}-[0-9]{2}-[0-9]{2})[.]csv[.]gz$`)
	btNVDName   = regexp.MustCompile(`^nvdcve-2[.]0-([0-9]{4})[.]json[.]gz$`)
	btCVEPrefix = []byte("CVE-")
)

// btInputFile is one input file as backtest_inputs.json records it. An EPSS
// file also carries the model version and the score date of its first line.
type btInputFile struct {
	Name         string `json:"name"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
	ModelVersion string `json:"model_version,omitempty"`
	ScoreDate    string `json:"score_date,omitempty"`
}

// btVector is the CVSS v3.x vector of a CVE of the NVD feeds and the metric
// that gave it. Both are empty for a CVE of the feeds with no v3.x metric.
type btVector struct {
	Vector string
	Source string
}

// btInputs is what the backtest reads before its pass over the EPSS files.
type btInputs struct {
	dir      string
	epss     map[int]string // day -> EPSS file name under dir
	kev      map[string]int // CVE -> dateAdded day
	vectors  map[string]btVector
	files    []btInputFile // the KEV catalog and the NVD feeds
	nvdYears []int
}

// btParseDay reads a calendar day as the count of days since 1970-01-01, so
// that day arithmetic is integer arithmetic on a UTC day key.
func btParseDay(s string) (int, error) {
	t, err := time.Parse(btDateLayout, s)
	if err != nil {
		return 0, err
	}
	return int(t.Unix() / btSecondsPerDay), nil
}

// btFormatDay writes a day key as YYYY-MM-DD.
func btFormatDay(d int) string {
	return time.Unix(int64(d)*btSecondsPerDay, 0).UTC().Format(btDateLayout)
}

// btLoadInputs lists the EPSS files from d0 and reads the KEV catalog and the
// vectors of the NVD feeds.
func btLoadInputs(dir string, d0 int) (*btInputs, error) {
	epss, err := btListEPSS(dir, d0)
	if err != nil {
		return nil, err
	}
	kev, kevFile, err := btReadKEV(dir)
	if err != nil {
		return nil, err
	}
	vectors, feeds, years, err := btReadVectors(dir)
	if err != nil {
		return nil, err
	}
	return &btInputs{
		dir: dir, epss: epss, kev: kev, vectors: vectors,
		files: append([]btInputFile{kevFile}, feeds...), nvdYears: years,
	}, nil
}

// btCountingReader counts the bytes read through it.
type btCountingReader struct {
	r io.Reader
	n int64
}

func (c *btCountingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// btReadInput opens one input file, hands its content to read when read is not
// nil, and returns its size and SHA-256. The hash covers the whole file, which
// is read to its end after read returns. Every error names the file.
func btReadInput(dir, name string, read func(io.Reader) error) (btInputFile, error) {
	path := filepath.Join(dir, filepath.FromSlash(name))
	f, err := os.Open(path) // #nosec G703 -- a file in the inputs directory the operator names on the command line
	if err != nil {
		return btInputFile{}, fmt.Errorf("input file %s: %w", name, err)
	}
	h := sha256.New()
	cr := &btCountingReader{r: io.TeeReader(f, h)}
	var rerr error
	if read != nil {
		rerr = read(cr)
	}
	if rerr == nil {
		_, rerr = io.Copy(io.Discard, cr)
	}
	if err := errors.Join(rerr, f.Close()); err != nil {
		return btInputFile{}, fmt.Errorf("input file %s: %w", name, err)
	}
	return btInputFile{Name: name, Size: cr.n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// btListEPSS returns the daily EPSS files from d0 by day. A directory that
// holds no such file is an error.
func btListEPSS(dir string, d0 int) (map[int]string, error) {
	entries, err := os.ReadDir(filepath.Join(dir, btEPSSDir)) // #nosec G703 -- the inputs directory the operator names on the command line
	if err != nil {
		return nil, fmt.Errorf("EPSS directory: %w", err)
	}
	files := map[int]string{}
	for _, e := range entries {
		m := btEPSSName.FindStringSubmatch(e.Name())
		if m == nil || e.IsDir() {
			continue
		}
		day, err := btParseDay(m[1])
		if err != nil {
			return nil, fmt.Errorf("input file %s/%s: %w", btEPSSDir, e.Name(), err)
		}
		if day >= d0 {
			files[day] = btEPSSDir + "/" + e.Name()
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("the EPSS directory holds no daily file from %s", btFormatDay(d0))
	}
	return files, nil
}

// btReadLine returns one line without its line end, or io.EOF after the last.
func btReadLine(br *bufio.Reader) ([]byte, error) {
	line, err := br.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return nil, errors.New("a line is longer than the read buffer")
	case errors.Is(err, io.EOF) && len(line) == 0:
		return nil, io.EOF
	case err != nil && !errors.Is(err, io.EOF):
		return nil, err
	}
	return bytes.TrimRight(line, "\r\n"), nil
}

// btEPSSRow receives one row of a daily EPSS file. cve is valid during the call only.
type btEPSSRow func(cve []byte, epss, percentile float64)

// btParseEPSS reads one daily EPSS file: the comment line with model_version
// and score_date, the header line, then one row per CVE. A file of another
// shape, one that holds no row, or one that decompresses to more than
// maxBytes is an error.
func btParseEPSS(r io.Reader, maxBytes int64, row btEPSSRow) (modelVersion, scoreDate string, err error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return "", "", err
	}
	br := bufio.NewReaderSize(btBound(gz, maxBytes), 1<<16)
	first, err := btReadLine(br)
	if err != nil {
		return "", "", fmt.Errorf("line 1: %w", err)
	}
	if modelVersion, scoreDate, err = btParseEPSSComment(first); err != nil {
		return "", "", err
	}
	header, err := btReadLine(br)
	if err != nil {
		return "", "", fmt.Errorf("line 2: %w", err)
	}
	if string(header) != btEPSSHeader {
		return "", "", fmt.Errorf("line 2 is not the header %q", btEPSSHeader)
	}
	rows, err := btParseEPSSRows(br, row)
	if err != nil {
		return "", "", err
	}
	if rows == 0 {
		return "", "", errors.New("the file holds no CVE row")
	}
	return modelVersion, scoreDate, gz.Close()
}

// btParseEPSSComment reads the first line of an EPSS file, of the form
// "#model_version:v2025.03.14,score_date:2025-03-17T12:55:00Z".
func btParseEPSSComment(line []byte) (modelVersion, scoreDate string, err error) {
	s, ok := strings.CutPrefix(string(line), "#")
	if !ok {
		return "", "", errors.New("line 1 is not the comment line with model_version and score_date")
	}
	for _, field := range strings.Split(s, ",") {
		key, value, _ := strings.Cut(field, ":")
		switch key {
		case "model_version":
			modelVersion = value
		case "score_date":
			scoreDate = value
		}
	}
	if modelVersion == "" || scoreDate == "" {
		return "", "", errors.New("line 1 lacks model_version or score_date")
	}
	return modelVersion, scoreDate, nil
}

// btCheckScoreDate refuses a daily EPSS file whose score_date is not on the
// day in its file name, so that a file stored under another day's name is not
// read as the scores of that day. The score date starts with the day, then
// ends or goes on with the time after a "T".
func btCheckScoreDate(name, scoreDate string) error {
	m := btEPSSName.FindStringSubmatch(filepath.Base(filepath.FromSlash(name)))
	if m == nil {
		return fmt.Errorf("the file name %s holds no day", name)
	}
	if rest, ok := strings.CutPrefix(scoreDate, m[1]); !ok || (rest != "" && rest[0] != 'T') {
		return fmt.Errorf("score_date %s is not on the day %s of the file name", scoreDate, m[1])
	}
	return nil
}

// btParseEPSSRows reads the rows after the header to the end of the file.
func btParseEPSSRows(br *bufio.Reader, row btEPSSRow) (int, error) {
	rows := 0
	for lineNo := 3; ; lineNo++ {
		line, err := btReadLine(br)
		if errors.Is(err, io.EOF) {
			return rows, nil
		}
		if err != nil {
			return rows, fmt.Errorf("line %d: %w", lineNo, err)
		}
		if len(line) == 0 {
			continue
		}
		cve, epss, percentile, err := btParseEPSSRow(line)
		if err != nil {
			return rows, fmt.Errorf("line %d: %w", lineNo, err)
		}
		row(cve, epss, percentile)
		rows++
	}
}

// btParseEPSSRow splits one row into its three fields without an allocation.
func btParseEPSSRow(line []byte) (cve []byte, epss, percentile float64, err error) {
	c1 := bytes.IndexByte(line, ',')
	if c1 <= 0 {
		return nil, 0, 0, errors.New("the row does not have three fields")
	}
	rest := line[c1+1:]
	c2 := bytes.IndexByte(rest, ',')
	if c2 < 0 || bytes.IndexByte(rest[c2+1:], ',') >= 0 {
		return nil, 0, 0, errors.New("the row does not have three fields")
	}
	cve = line[:c1]
	if !bytes.HasPrefix(cve, btCVEPrefix) {
		return nil, 0, 0, fmt.Errorf("%q is not a CVE identifier", cve)
	}
	if epss, err = btParseUnit(rest[:c2]); err != nil {
		return nil, 0, 0, err
	}
	if percentile, err = btParseUnit(rest[c2+1:]); err != nil {
		return nil, 0, 0, err
	}
	return cve, epss, percentile, nil
}

// btParseUnit reads a number from 0 to 1.
func btParseUnit(b []byte) (float64, error) {
	v, err := strconv.ParseFloat(string(b), 64)
	if err != nil {
		return 0, err
	}
	if v < 0 || v > 1 || math.IsNaN(v) {
		return 0, fmt.Errorf("value %s is outside 0 to 1", b)
	}
	return v, nil
}

// btKEVCatalog holds the fields of the KEV catalog that the backtest reads.
type btKEVCatalog struct {
	Vulnerabilities []struct {
		CVEID     string `json:"cveID"`
		DateAdded string `json:"dateAdded"`
	} `json:"vulnerabilities"`
}

// btReadKEV reads the dateAdded day of each CVE of the KEV catalog. A catalog
// with no entry, or an entry with no CVE or no valid dateAdded, is an error.
func btReadKEV(dir string) (map[string]int, btInputFile, error) {
	kev := map[string]int{}
	file, err := btReadInput(dir, btKEVFile, func(r io.Reader) error {
		var cat btKEVCatalog
		if err := json.NewDecoder(r).Decode(&cat); err != nil {
			return err
		}
		if len(cat.Vulnerabilities) == 0 {
			return errors.New("the KEV catalog holds no entry")
		}
		for _, e := range cat.Vulnerabilities {
			day, err := btParseDay(e.DateAdded)
			if err != nil || e.CVEID == "" {
				return fmt.Errorf("KEV entry %q has no CVE or no valid dateAdded %q", e.CVEID, e.DateAdded)
			}
			if prev, ok := kev[e.CVEID]; !ok || day < prev {
				kev[e.CVEID] = day
			}
		}
		return nil
	})
	return kev, file, err
}

// btNVDMetric is one CVSS metric of an NVD 2.0 record.
type btNVDMetric struct {
	Type     string `json:"type"`
	CVSSData struct {
		VectorString string `json:"vectorString"`
	} `json:"cvssData"`
}

// btNVDRecord holds the fields of an NVD 2.0 record that the backtest reads.
type btNVDRecord struct {
	CVE struct {
		ID      string `json:"id"`
		Metrics struct {
			V31 []btNVDMetric `json:"cvssMetricV31"`
			V30 []btNVDMetric `json:"cvssMetricV30"`
		} `json:"metrics"`
	} `json:"cve"`
}

// btPickVector reads the vector of one record in the order of the method: the
// Primary metric of cvssMetricV31, else the Primary metric of cvssMetricV30,
// else the first Secondary metric of cvssMetricV31, else the first of
// cvssMetricV30. A record with none of the four has no vector.
func btPickVector(rec *btNVDRecord) btVector {
	m := rec.CVE.Metrics
	for _, src := range []struct {
		list []btNVDMetric
		typ  string
		name string
	}{
		{m.V31, "Primary", btSourceV31Primary},
		{m.V30, "Primary", btSourceV30Primary},
		{m.V31, "Secondary", btSourceV31Secondary},
		{m.V30, "Secondary", btSourceV30Secondary},
	} {
		for _, metric := range src.list {
			if metric.Type == src.typ && metric.CVSSData.VectorString != "" {
				return btVector{Vector: metric.CVSSData.VectorString, Source: src.name}
			}
		}
	}
	return btVector{}
}

// btListNVD returns the NVD 2.0 yearly feeds of the inputs directory in year
// order. A directory that holds no feed is an error.
func btListNVD(dir string) (names []string, years []int, err error) {
	entries, err := os.ReadDir(filepath.Join(dir, btNVDDir)) // #nosec G703 -- the inputs directory the operator names on the command line
	if err != nil {
		return nil, nil, fmt.Errorf("NVD directory: %w", err)
	}
	for _, e := range entries {
		m := btNVDName.FindStringSubmatch(e.Name())
		if m == nil || e.IsDir() {
			continue
		}
		year, err := strconv.Atoi(m[1])
		if err != nil {
			return nil, nil, fmt.Errorf("input file %s/%s: %w", btNVDDir, e.Name(), err)
		}
		names = append(names, btNVDDir+"/"+e.Name())
		years = append(years, year)
	}
	if len(names) == 0 {
		return nil, nil, errors.New("the NVD directory holds no nvdcve-2.0-YYYY.json.gz feed")
	}
	return names, years, nil
}

// btVectorCache is the cache file of the vectors: the feeds it was read from
// and one entry per CVE of the feeds.
type btVectorCache struct {
	Feeds   []btInputFile    `json:"feeds"`
	Vectors []btCachedVector `json:"vectors"`
}

type btCachedVector struct {
	CVE    string `json:"cve"`
	Vector string `json:"vector,omitempty"`
	Source string `json:"source,omitempty"`
}

// btReadVectors reads the vector of every CVE of the NVD feeds. It reuses the
// cache file when the cache records the same name, size and SHA-256 for every
// feed, and otherwise reads the feeds with a streaming decoder and writes the
// cache.
func btReadVectors(dir string) (map[string]btVector, []btInputFile, []int, error) {
	names, years, err := btListNVD(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	feeds := make([]btInputFile, 0, len(names))
	for _, name := range names {
		f, err := btReadInput(dir, name, nil)
		if err != nil {
			return nil, nil, nil, err
		}
		feeds = append(feeds, f)
	}
	cached, ok, err := btReadVectorCache(dir, feeds)
	if err != nil || ok {
		return cached, feeds, years, err
	}
	vectors := map[string]btVector{}
	for _, name := range names {
		parse := func(r io.Reader) error { return btParseNVDFeed(r, vectors, btMaxNVDFeedBytes) }
		if _, err := btReadInput(dir, name, parse); err != nil {
			return nil, nil, nil, err
		}
	}
	return vectors, feeds, years, btWriteVectorCache(dir, feeds, vectors)
}

// btReadVectorCache returns the cached vectors when the cache matches feeds.
// An absent cache or one read from other feeds is not used. A cache that
// cannot be read or does not parse is an error.
func btReadVectorCache(dir string, feeds []btInputFile) (map[string]btVector, bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(btVectorCacheFile))) // #nosec G703 -- the cache file in the inputs directory the operator names
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("cache file %s: %w", btVectorCacheFile, err)
	}
	var c btVectorCache
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, false, fmt.Errorf("cache file %s: %w", btVectorCacheFile, err)
	}
	if !slices.Equal(c.Feeds, feeds) {
		return nil, false, nil
	}
	if len(c.Vectors) == 0 {
		return nil, false, fmt.Errorf("cache file %s holds no CVE", btVectorCacheFile)
	}
	vectors := make(map[string]btVector, len(c.Vectors))
	for _, v := range c.Vectors {
		vectors[v.CVE] = btVector{Vector: v.Vector, Source: v.Source}
	}
	return vectors, true, nil
}

func btWriteVectorCache(dir string, feeds []btInputFile, vectors map[string]btVector) error {
	c := btVectorCache{Feeds: feeds, Vectors: make([]btCachedVector, 0, len(vectors))}
	for cve, v := range vectors {
		c.Vectors = append(c.Vectors, btCachedVector{CVE: cve, Vector: v.Vector, Source: v.Source})
	}
	sort.Slice(c.Vectors, func(i, j int) bool { return c.Vectors[i].CVE < c.Vectors[j].CVE })
	return btWriteJSON(filepath.Join(dir, filepath.FromSlash(btVectorCacheFile)), c, false)
}

// btParseNVDFeed streams one NVD 2.0 feed and adds the vector of each CVE
// record to out. The first record of a CVE is kept. A feed with no record, or
// one that decompresses to more than maxBytes, is an error.
func btParseNVDFeed(r io.Reader, out map[string]btVector, maxBytes int64) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	body := btBound(gz, maxBytes)
	dec := json.NewDecoder(body)
	if err := btExpectDelim(dec, '{'); err != nil {
		return err
	}
	records := 0
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("expected a key of the feed object, found %v", tok)
		}
		if key != "vulnerabilities" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return err
			}
			continue
		}
		n, err := btDecodeNVDRecords(dec, out)
		if err != nil {
			return err
		}
		records += n
	}
	if err := btExpectDelim(dec, '}'); err != nil {
		return err
	}
	if records == 0 {
		return errors.New("the feed holds no CVE record")
	}
	// Reading to the end checks the gzip checksum of the whole feed.
	if _, err := io.Copy(io.Discard, body); err != nil {
		return err
	}
	return gz.Close()
}

func btDecodeNVDRecords(dec *json.Decoder, out map[string]btVector) (int, error) {
	if err := btExpectDelim(dec, '['); err != nil {
		return 0, err
	}
	n := 0
	for dec.More() {
		var rec btNVDRecord
		if err := dec.Decode(&rec); err != nil {
			return n, fmt.Errorf("record %d: %w", n+1, err)
		}
		if rec.CVE.ID == "" {
			return n, fmt.Errorf("record %d has no CVE id", n+1)
		}
		if _, seen := out[rec.CVE.ID]; !seen {
			out[rec.CVE.ID] = btPickVector(&rec)
		}
		n++
	}
	return n, btExpectDelim(dec, ']')
}

func btExpectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return fmt.Errorf("expected %q, found %v", want, tok)
	}
	return nil
}

// btWriteJSON writes v as JSON with a trailing line feed. Struct fields keep
// their declared order and map keys are sorted, so the key order is stable.
func btWriteJSON(path string, v any, indent bool) error {
	var b []byte
	var err error
	if indent {
		b, err = json.MarshalIndent(v, "", "  ")
	} else {
		b, err = json.Marshal(v)
	}
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600) // #nosec G703 -- a fixed file name in a directory the operator names on the command line
}
