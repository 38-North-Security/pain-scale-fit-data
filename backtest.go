package main

// This file holds the backtest of the exploitability test on public data. The
// exploitability test holds for a CVE on a day when any of four conditions
// holds: C1, the KEV catalog lists the CVE; C2, its EPSS percentile is at least
// 0.95; C3, its CVSS v3.x vector is a low-friction vector (PR:N, UI:N, AC:L);
// C4, its LEV value is at least 0.10. The command reads the daily EPSS files,
// the KEV catalog and the NVD feeds from local files and reports how the
// conditions behave before a KEV listing (M1), over all CVEs (M2), against
// later KEV listings (M3), over the KEV catalog (M4), at other cutoffs (M5),
// and for the CVEs that the LEV condition adds (M6). It imports the Go
// standard library only and holds no network code.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// btD0Date is the first day of EPSS model version v2025.03.14 and the
	// first day of the window.
	btD0Date = "2025-03-17"
	// btAdditionsLag sets the KEV additions: the catalog entries with
	// dateAdded from D0 plus this many days to D1.
	btAdditionsLag = 30
	// btHorizon is the count of days after a snapshot day over which M3
	// counts KEV listings.
	btHorizon = 90
	// btLEVDivisor is the 30 of the daily LEV equation: 1 - the product of
	// (1 - epss/30) over the days.
	btLEVDivisor = 30.0
	// btWilsonZ is the normal quantile of a two-sided 95% interval.
	btWilsonZ = 1.959963984540054
	// btFirstNVDYear is the year of the first NVD yearly feed.
	btFirstNVDYear = 2002
	btNoValue      = "n/a"
)

// btLeadDays are the k of M1: the values are read k days before dateAdded.
var btLeadDays = []int{1, 7, 30}

// btCutoffs are the EPSS percentile cutoff of C2 and the LEV cutoff of C4.
type btCutoffs struct {
	Percentile float64 `json:"epss_percentile"`
	LEV        float64 `json:"lev_value"`
}

var (
	btBaseCutoffs  = btCutoffs{Percentile: 0.95, LEV: 0.10}
	btOtherCutoffs = []btCutoffs{{0.90, 0.10}, {0.99, 0.10}, {0.95, 0.05}, {0.95, 0.20}}
)

// btMeetsPercentile is condition C2. An absent EPSS percentile satisfies no condition.
func btMeetsPercentile(percentile *float64, cutoff float64) bool {
	return percentile != nil && *percentile >= cutoff
}

// btMeetsLEV is condition C4. An absent LEV value satisfies no condition.
func btMeetsLEV(lev *float64, cutoff float64) bool {
	return lev != nil && *lev >= cutoff
}

// btValuesNLH are the values None, Low and High that PR, C, I and A take.
const btValuesNLH = "NLH"

// btBaseMetricValues are the eight base metrics of a CVSS v3.x vector and the
// values each takes.
var btBaseMetricValues = map[string]string{
	"AV": "NALP", "AC": "LH", "PR": btValuesNLH, "UI": "NR", "S": "UC", "C": btValuesNLH, "I": btValuesNLH,
	"A": btValuesNLH,
}

// btLowFriction is condition C3: the vector is a CVSS v3.0 or v3.1 vector
// with every base metric present once with a valid value, and with PR:N, UI:N
// and AC:L. An absent or malformed vector satisfies no condition.
func btLowFriction(vector string) bool {
	parts := strings.Split(strings.TrimSpace(vector), "/")
	if parts[0] != "CVSS:3.0" && parts[0] != "CVSS:3.1" {
		return false
	}
	values := make(map[string]string, len(parts))
	for _, p := range parts[1:] {
		if p == "" {
			continue
		}
		key, value, ok := strings.Cut(p, ":")
		if _, dup := values[key]; !ok || key == "" || value == "" || dup {
			return false
		}
		values[key] = value
	}
	for key, allowed := range btBaseMetricValues {
		v := values[key]
		if len(v) != 1 || !strings.Contains(allowed, v) {
			return false
		}
	}
	return values["PR"] == "N" && values["UI"] == "N" && values["AC"] == "L"
}

// btLEVTerm is the log of one day's factor 1 - epss/30 of the LEV value.
func btLEVTerm(epss float64) float64 {
	return math.Log1p(-epss / btLEVDivisor)
}

// btLEV is the LEV value of a sum of daily log factors: 1 - exp(sum).
func btLEV(logSum float64) float64 {
	return -math.Expm1(logSum)
}

// btFlags are the conditions of one CVE on one day, with whether it has a vector.
type btFlags struct {
	kev, percentile, lowFriction, lev, hasVector bool
}

// btGroup is a set of CVEs named by the conditions they satisfy.
type btGroup struct {
	Name string
	in   func(btFlags) bool
}

var (
	btGroupC2      = btGroup{"C2", func(f btFlags) bool { return f.percentile }}
	btGroupC3      = btGroup{"C3", func(f btFlags) bool { return f.lowFriction }}
	btGroupC4      = btGroup{"C4", func(f btFlags) bool { return f.lev }}
	btGroupC4NotC2 = btGroup{"C4 and not C2", func(f btFlags) bool { return f.lev && !f.percentile }}
	btGroupC2OrC4  = btGroup{"C2 or C4", func(f btFlags) bool { return f.percentile || f.lev }}
	btGroupAny     = btGroup{"Any of C2, C3, C4", func(f btFlags) bool { return f.percentile || f.lowFriction || f.lev }}
	btGroupC3Alone = btGroup{"C3 alone", func(f btFlags) bool { return f.lowFriction && !f.percentile && !f.lev }}
	btGroupNone    = btGroup{"None", func(f btFlags) bool { return !f.percentile && !f.lowFriction && !f.lev }}
	btGroupAll     = btGroup{"All", func(btFlags) bool { return true }}

	btM1Groups = []btGroup{btGroupC2, btGroupC3, btGroupC4, btGroupC2OrC4, btGroupAny, btGroupC3Alone, btGroupNone}
	btM3Groups = []btGroup{
		btGroupC2, btGroupC4, btGroupC4NotC2, btGroupC3, btGroupC3Alone, btGroupC2OrC4, btGroupAny, btGroupNone, btGroupAll,
	}
)

func btCount(b bool) int {
	if b {
		return 1
	}
	return 0
}

// btAdditionRead is what M1 read for one KEV addition k days before its
// dateAdded. The EPSS percentile and the LEV value are null when no EPSS file
// up to that day holds the CVE.
type btAdditionRead struct {
	K            int      `json:"k"`
	Day          string   `json:"day"`
	Percentile   *float64 `json:"epss_percentile"`
	LEV          *float64 `json:"lev_value"`
	Vector       string   `json:"vector"`
	VectorSource string   `json:"vector_source"`
}

func (r btAdditionRead) flags(cut btCutoffs) btFlags {
	return btFlags{
		percentile:  btMeetsPercentile(r.Percentile, cut.Percentile),
		lowFriction: btLowFriction(r.Vector),
		lev:         btMeetsLEV(r.LEV, cut.LEV),
		hasVector:   r.Vector != "",
	}
}

// btAddition is one KEV addition and its reads, one for each k.
type btAddition struct {
	CVE       string           `json:"cve"`
	DateAdded string           `json:"date_added"`
	Reads     []btAdditionRead `json:"reads"`
}

// btM1Row is one condition of M1: the count of all additions that satisfy it
// and the count of the additions with an EPSS row that satisfy it.
type btM1Row struct {
	Group         string
	Count         int
	CountWithEPSS int
}

// btM1 is the table of M1 for one k at one pair of cutoffs.
type btM1 struct {
	K         int
	Cutoffs   btCutoffs
	Additions int
	WithEPSS  int
	Rows      []btM1Row
}

// btComputeM1 computes M1 for k from the reads of the KEV additions.
func btComputeM1(adds []btAddition, k int, cut btCutoffs) btM1 {
	m := btM1{K: k, Cutoffs: cut, Rows: make([]btM1Row, len(btM1Groups))}
	for gi, g := range btM1Groups {
		m.Rows[gi].Group = g.Name
	}
	for _, a := range adds {
		for _, r := range a.Reads {
			if r.K == k {
				m.add(r.flags(cut), r.Percentile != nil)
			}
		}
	}
	return m
}

func (m *btM1) add(f btFlags, withEPSS bool) {
	m.Additions++
	m.WithEPSS += btCount(withEPSS)
	for gi, g := range btM1Groups {
		if g.in(f) {
			m.Rows[gi].Count++
			m.Rows[gi].CountWithEPSS += btCount(withEPSS)
		}
	}
}

// btM2 is M2 on one day: the CVEs with an EPSS row on or before the day and
// the count of them in each group.
type btM2 struct {
	WithEPSS         int `json:"cves_with_epss_row"`
	KEV              int `json:"c1"`
	Percentile       int `json:"c2"`
	LowFriction      int `json:"c3"`
	LEV              int `json:"c4"`
	LEVNotPercentile int `json:"c4_and_not_c2"`
	PercentileOrLEV  int `json:"c2_or_c4"`
	Any              int `json:"any_of_c2_c3_c4"`
	LowFrictionAlone int `json:"c3_alone"`
	NoVector         int `json:"no_vector"`
}

func (m *btM2) add(f btFlags) {
	m.WithEPSS++
	m.KEV += btCount(f.kev)
	m.Percentile += btCount(f.percentile)
	m.LowFriction += btCount(f.lowFriction)
	m.LEV += btCount(f.lev)
	m.LEVNotPercentile += btCount(btGroupC4NotC2.in(f))
	m.PercentileOrLEV += btCount(btGroupC2OrC4.in(f))
	m.Any += btCount(btGroupAny.in(f))
	m.LowFrictionAlone += btCount(btGroupC3Alone.in(f))
	m.NoVector += btCount(!f.hasVector)
}

// btM3Group is one group of M3: the CVEs not in the catalog on the snapshot
// day and the count of them added to the catalog within the horizon.
type btM3Group struct {
	Group string `json:"group"`
	CVEs  int    `json:"cves"`
	Added int    `json:"added_within_horizon"`
}

// btM3 is M3 on one snapshot day.
type btM3 struct {
	Groups []btM3Group `json:"groups"`
}

// btM4 is M4 on one day: the catalog entries on the day, those whose CVE has
// an EPSS row, and the count of those with C4, C2, C3 and any of the three.
type btM4 struct {
	CatalogEntries int `json:"catalog_entries"`
	WithEPSS       int `json:"with_epss_row"`
	LEV            int `json:"c4"`
	Percentile     int `json:"c2"`
	LowFriction    int `json:"c3"`
	Any            int `json:"any_of_c2_c3_c4"`
}

// btSnapshot holds M2, M3 and M4 of one snapshot day. M3 is null when the
// snapshot day plus the horizon is after D1.
type btSnapshot struct {
	Day string `json:"day"`
	M2  btM2   `json:"m2"`
	M3  *btM3  `json:"m3"`
	M4  btM4   `json:"m4"`
}

// btM5M2 is M2 of the last snapshot day at another pair of cutoffs.
type btM5M2 struct {
	Cutoffs btCutoffs `json:"cutoffs"`
	M2      btM2      `json:"m2"`
}

// btM6 counts the CVEs that satisfy C4 and not C2 on at least one snapshot
// day, and those of them in the catalog on D1 with a dateAdded after the
// first such snapshot day.
type btM6 struct {
	CVEs        int `json:"cves_c4_and_not_c2_on_a_snapshot_day"`
	ListedAfter int `json:"in_catalog_on_d1_added_after_first_such_day"`
}

// btModelChange is a day on which the EPSS model version differs from the
// version of the file before it.
type btModelChange struct {
	Day, From, To string
}

// btSourceCount is the count of CVEs of the NVD feeds whose vector came from
// one source.
type btSourceCount struct {
	Source string `json:"source"`
	CVEs   int    `json:"cves"`
}

// btReport is the result of one run.
type btReport struct {
	D0, D1        int
	EPSSFiles     int
	Missing       []int
	ModelChanges  []btModelChange
	KEVEntries    int
	NVDYears      []int
	VectorSources []btSourceCount
	Inputs        []btInputFile
	Additions     []btAddition
	M1            []btM1
	Snapshots     []btSnapshot
	M5M1          []btM1
	M5M2          []btM5M2
	M6            btM6
	M7            *btSweep // null when the run computes no grid
}

// btState is the running state of the pass over the EPSS files: for each CVE
// with an EPSS row so far, its latest EPSS percentile and the running log sum
// of its LEV value, with the static facts the conditions read.
type btState struct {
	in           *btInputs
	index        map[string]int
	cves         []string
	percentile   []float64
	logSum       []float64
	kevDay       []int
	lowFriction  []bool
	hasVector    []bool
	firstLEVOnly []int
	// endOfDay, when set, runs at the end of each day of the pass.
	endOfDay func(day int)
}

func (st *btState) addRow(cve []byte, epss, percentile float64) {
	i, ok := st.index[string(cve)]
	if !ok {
		i = st.addCVE(string(cve))
	}
	st.percentile[i] = percentile
	st.logSum[i] += btLEVTerm(epss)
}

func (st *btState) addCVE(cve string) int {
	i := len(st.cves)
	st.index[cve] = i
	st.cves = append(st.cves, cve)
	st.percentile = append(st.percentile, 0)
	st.logSum = append(st.logSum, 0)
	kevDay, listed := st.in.kev[cve]
	if !listed {
		kevDay = btNoDay
	}
	st.kevDay = append(st.kevDay, kevDay)
	v := st.in.vectors[cve]
	st.lowFriction = append(st.lowFriction, btLowFriction(v.Vector))
	st.hasVector = append(st.hasVector, v.Vector != "")
	st.firstLEVOnly = append(st.firstLEVOnly, btNoDay)
	return i
}

// ingest reads one daily EPSS file into the state.
func (st *btState) ingest(name string) (btInputFile, error) {
	var model, scoreDate string
	file, err := btReadInput(st.in.dir, name, func(r io.Reader) error {
		var err error
		model, scoreDate, err = btParseEPSS(r, btMaxEPSSFileBytes, st.addRow)
		if err != nil {
			return err
		}
		return btCheckScoreDate(name, scoreDate)
	})
	file.ModelVersion, file.ScoreDate = model, scoreDate
	return file, err
}

func (st *btState) flags(i, day int, cut btCutoffs) btFlags {
	lev := btLEV(st.logSum[i])
	return btFlags{
		kev:         st.kevDay[i] <= day,
		percentile:  btMeetsPercentile(&st.percentile[i], cut.Percentile),
		lowFriction: st.lowFriction[i],
		lev:         btMeetsLEV(&lev, cut.LEV),
		hasVector:   st.hasVector[i],
	}
}

// btQuery is one read of M1: an addition and the index of its read.
type btQuery struct{ addition, read int }

// answer records the values of each query of the day.
func (st *btState) answer(queries []btQuery, adds []btAddition) {
	for _, q := range queries {
		i, ok := st.index[adds[q.addition].CVE]
		if !ok {
			continue
		}
		percentile, lev := st.percentile[i], btLEV(st.logSum[i])
		r := &adds[q.addition].Reads[q.read]
		r.Percentile, r.LEV = &percentile, &lev
	}
}

func (st *btState) m2(day int, cut btCutoffs) btM2 {
	var m btM2
	for i := range st.cves {
		m.add(st.flags(i, day, cut))
	}
	return m
}

func (st *btState) m3(day int) *btM3 {
	m := &btM3{Groups: make([]btM3Group, len(btM3Groups))}
	for gi, g := range btM3Groups {
		m.Groups[gi].Group = g.Name
	}
	for i := range st.cves {
		if st.kevDay[i] <= day {
			continue
		}
		f := st.flags(i, day, btBaseCutoffs)
		added := btCount(st.kevDay[i] <= day+btHorizon)
		for gi, g := range btM3Groups {
			if g.in(f) {
				m.Groups[gi].CVEs++
				m.Groups[gi].Added += added
			}
		}
	}
	return m
}

func (st *btState) m4(day int) btM4 {
	var m btM4
	for _, d := range st.in.kev {
		m.CatalogEntries += btCount(d <= day)
	}
	for i := range st.cves {
		if st.kevDay[i] > day {
			continue
		}
		f := st.flags(i, day, btBaseCutoffs)
		m.WithEPSS++
		m.LEV += btCount(f.lev)
		m.Percentile += btCount(f.percentile)
		m.LowFriction += btCount(f.lowFriction)
		m.Any += btCount(btGroupAny.in(f))
	}
	return m
}

// snapshot computes M2, M3 and M4 of one snapshot day and marks, for M6, the
// first snapshot day on which a CVE satisfies C4 and not C2.
func (st *btState) snapshot(day, d1 int) btSnapshot {
	snap := btSnapshot{Day: btFormatDay(day), M2: st.m2(day, btBaseCutoffs), M4: st.m4(day)}
	if day+btHorizon <= d1 {
		snap.M3 = st.m3(day)
	}
	for i := range st.cves {
		if st.firstLEVOnly[i] == btNoDay && btGroupC4NotC2.in(st.flags(i, day, btBaseCutoffs)) {
			st.firstLEVOnly[i] = day
		}
	}
	return snap
}

func (st *btState) m6(d1 int) btM6 {
	var m btM6
	for i, first := range st.firstLEVOnly {
		if first == btNoDay {
			continue
		}
		m.CVEs++
		m.ListedAfter += btCount(st.kevDay[i] <= d1 && st.kevDay[i] > first)
	}
	return m
}

// btSnapshotDays returns the first day of each month after d0, and d1.
func btSnapshotDays(d0, d1 int) []int {
	t := time.Unix(int64(d0)*btSecondsPerDay, 0).UTC()
	var days []int
	for m := time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, time.UTC); ; m = m.AddDate(0, 1, 0) {
		d := int(m.Unix() / btSecondsPerDay)
		if d > d1 {
			break
		}
		days = append(days, d)
	}
	if len(days) == 0 || days[len(days)-1] != d1 {
		days = append(days, d1)
	}
	return days
}

// btKEVAdditions returns the KEV additions in dateAdded order and the queries
// of M1 by day.
func btKEVAdditions(in *btInputs, d0, d1 int) ([]btAddition, map[int][]btQuery) {
	type listed struct {
		cve string
		day int
	}
	var entries []listed
	for cve, day := range in.kev {
		if day >= d0+btAdditionsLag && day <= d1 {
			entries = append(entries, listed{cve, day})
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].day != entries[j].day {
			return entries[i].day < entries[j].day
		}
		return entries[i].cve < entries[j].cve
	})
	adds := make([]btAddition, len(entries))
	queries := map[int][]btQuery{}
	for ai, e := range entries {
		v := in.vectors[e.cve]
		adds[ai] = btAddition{CVE: e.cve, DateAdded: btFormatDay(e.day)}
		for ri, k := range btLeadDays {
			adds[ai].Reads = append(adds[ai].Reads, btAdditionRead{
				K: k, Day: btFormatDay(e.day - k), Vector: v.Vector, VectorSource: v.Source,
			})
			queries[e.day-k] = append(queries[e.day-k], btQuery{ai, ri})
		}
	}
	return adds, queries
}

// btCountSources counts the CVEs of the NVD feeds by the source of their vector.
func btCountSources(vectors map[string]btVector) []btSourceCount {
	counts := map[string]int{}
	for _, v := range vectors {
		counts[v.Source]++
	}
	out := make([]btSourceCount, 0, 5)
	for _, s := range []string{btSourceV31Primary, btSourceV30Primary, btSourceV31Secondary, btSourceV30Secondary} {
		out = append(out, btSourceCount{Source: s, CVEs: counts[s]})
	}
	return append(out, btSourceCount{Source: "no vector", CVEs: counts[""]})
}

// btCompute runs the one pass over the EPSS files in date order and computes
// M1 to M6, and M7 over the grid when grid is not nil.
func btCompute(in *btInputs, d0 int, grid *btGrid) (*btReport, error) {
	d1 := d0
	for d := range in.epss {
		d1 = max(d1, d)
	}
	rep := &btReport{
		D0: d0, D1: d1, EPSSFiles: len(in.epss), KEVEntries: len(in.kev), NVDYears: in.nvdYears,
		VectorSources: btCountSources(in.vectors),
	}
	adds, queries := btKEVAdditions(in, d0, d1)
	snapDays := btSnapshotDays(d0, d1)
	st := &btState{in: in, index: map[string]int{}}
	var sw *btSweep
	if grid != nil {
		sw = btNewSweep(*grid, in.kev, d0, d1, adds, snapDays)
		st.endOfDay = func(d int) { sw.endOfDay(st, d) }
	}
	epssFiles, err := btPass(st, rep, d0, d1, adds, queries, snapDays)
	if err != nil {
		return nil, err
	}
	if sw != nil {
		sw.finish()
		rep.M7 = sw
	}
	rep.Additions = adds
	for _, k := range btLeadDays {
		rep.M1 = append(rep.M1, btComputeM1(adds, k, btBaseCutoffs))
	}
	for _, cut := range btOtherCutoffs {
		rep.M5M1 = append(rep.M5M1, btComputeM1(adds, btLeadDays[len(btLeadDays)-1], cut))
		rep.M5M2 = append(rep.M5M2, btM5M2{Cutoffs: cut, M2: st.m2(d1, cut)})
	}
	rep.M6 = st.m6(d1)
	rep.Inputs = append(append([]btInputFile{}, in.files...), epssFiles...)
	sort.Slice(rep.Inputs, func(i, j int) bool { return rep.Inputs[i].Name < rep.Inputs[j].Name })
	return rep, nil
}

// btPass walks the days from d0 to d1. On each day it reads the day's EPSS
// file when one exists, else records a missing day, then answers the M1
// queries of the day and computes the snapshot of a snapshot day.
func btPass(st *btState, rep *btReport, d0, d1 int, adds []btAddition, queries map[int][]btQuery,
	snapDays []int) ([]btInputFile, error) {
	var files []btInputFile
	next := 0
	for d := d0; d <= d1; d++ {
		if name, ok := st.in.epss[d]; ok {
			file, err := st.ingest(name)
			if err != nil {
				return nil, err
			}
			if n := len(files); n > 0 && files[n-1].ModelVersion != file.ModelVersion {
				rep.ModelChanges = append(rep.ModelChanges, btModelChange{
					Day: btFormatDay(d), From: files[n-1].ModelVersion, To: file.ModelVersion,
				})
			}
			files = append(files, file)
		} else {
			rep.Missing = append(rep.Missing, d)
		}
		st.answer(queries[d], adds)
		if next < len(snapDays) && snapDays[next] == d {
			rep.Snapshots = append(rep.Snapshots, st.snapshot(d, d1))
			next++
		}
		if st.endOfDay != nil {
			st.endOfDay(d)
		}
	}
	return files, nil
}

// cmdBacktest runs the subcommand "backtest [-sweep] -inputs DIR -out DIR".
func cmdBacktest(args []string) error {
	fs := flag.NewFlagSet("backtest", flag.ContinueOnError)
	inputs := fs.String("inputs", "", "directory that holds the epss, kev and nvd input directories")
	out := fs.String("out", "", "directory for backtest_inputs.json, backtest_kev_additions.json and backtest_snapshots.json")
	sweep := fs.Bool("sweep", false, "also compute M7 at the other LEV cutoffs and history windows and write "+btSweepJSON)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inputs == "" || *out == "" {
		return errors.New("backtest needs -inputs DIR and -out DIR")
	}
	var grid *btGrid
	if *sweep {
		grid = &btSweepGrid
	}
	start := time.Now()
	rep, err := btRun(*inputs, *out, grid)
	if err != nil {
		return err
	}
	fmt.Print(btRenderReport(rep))
	fmt.Printf("\nRun time: %s\n", time.Since(start).Round(time.Second))
	return nil
}

// btRun reads the inputs, computes the report and writes the three files, and
// backtest_sweep.json when grid is not nil.
func btRun(inputs, out string, grid *btGrid) (*btReport, error) {
	d0, err := btParseDay(btD0Date)
	if err != nil {
		return nil, err
	}
	in, err := btLoadInputs(inputs, d0)
	if err != nil {
		return nil, err
	}
	rep, err := btCompute(in, d0, grid)
	if err != nil {
		return nil, err
	}
	return rep, btWriteOutputs(out, rep)
}

// The three files of the run.
const (
	btInputsJSON    = "backtest_inputs.json"
	btAdditionsJSON = "backtest_kev_additions.json"
	btSnapshotsJSON = "backtest_snapshots.json"
)

type btInputsRecord struct {
	Files []btInputFile `json:"files"`
}

type btAdditionsRecord struct {
	D0        string       `json:"d0"`
	D1        string       `json:"d1"`
	LeadDays  []int        `json:"lead_days"`
	Additions []btAddition `json:"additions"`
}

type btSnapshotsRecord struct {
	D0            string          `json:"d0"`
	D1            string          `json:"d1"`
	Cutoffs       btCutoffs       `json:"cutoffs"`
	HorizonDays   int             `json:"horizon_days"`
	VectorSources []btSourceCount `json:"vector_sources"`
	Snapshots     []btSnapshot    `json:"snapshots"`
	M5M2          []btM5M2        `json:"m5_m2_last_snapshot"`
	M6            btM6            `json:"m6"`
}

// btShare writes x/n with four decimals, or n/a when n is zero.
func btShare(x, n int) string {
	if n == 0 {
		return btNoValue
	}
	return fmt.Sprintf("%.4f", float64(x)/float64(n))
}

// btWilson is the Wilson score interval at 95% of the share x/n, for n above zero.
func btWilson(x, n int) (lo, hi float64) {
	nf, p := float64(n), float64(x)/float64(n)
	z2 := btWilsonZ * btWilsonZ
	den := 1 + z2/nf
	center := (p + z2/(2*nf)) / den
	half := btWilsonZ * math.Sqrt(p*(1-p)/nf+z2/(4*nf*nf)) / den
	return center - half, center + half
}

func btWilsonText(x, n int) string {
	if n == 0 {
		return btNoValue
	}
	lo, hi := btWilson(x, n)
	return fmt.Sprintf("%.4f to %.4f", lo, hi)
}

// btCell writes a count with its share of n.
func btCell(x, n int) string {
	return fmt.Sprintf("%d (%s)", x, btShare(x, n))
}

// btRenderM1 writes the table of M1 for one k at one pair of cutoffs.
func btRenderM1(m btM1) string {
	var b strings.Builder
	fmt.Fprintf(&b, "k = %d days, EPSS percentile cutoff %.2f, LEV cutoff %.2f: %d KEV additions, "+
		"%d with an EPSS row on or before the day read.\n\n",
		m.K, m.Cutoffs.Percentile, m.Cutoffs.LEV, m.Additions, m.WithEPSS)
	b.WriteString("| Condition | Count | Share of all additions | Wilson 95% interval | Count with an EPSS row " +
		"| Share of those with an EPSS row |\n|---|---|---|---|---|---|\n")
	for _, r := range m.Rows {
		fmt.Fprintf(&b, "| %s | %d | %s | %s | %d | %s |\n", r.Group, r.Count, btShare(r.Count, m.Additions),
			btWilsonText(r.Count, m.Additions), r.CountWithEPSS, btShare(r.CountWithEPSS, m.WithEPSS))
	}
	return b.String()
}

// btM2Header is the header of an M2 table whose first column is named first.
func btM2Header(first string) string {
	return "| " + first + " | CVEs with an EPSS row | C1 | C2 | C3 | C4 | C4 and not C2 | C2 or C4 " +
		"| Any of C2, C3, C4 | C3 alone | No vector |\n|---|---|---|---|---|---|---|---|---|---|---|\n"
}

// btRenderM2Row writes one row of M2: each count with its share of the CVEs
// with an EPSS row.
func btRenderM2Row(label string, m btM2) string {
	var b strings.Builder
	fmt.Fprintf(&b, "| %s | %d |", label, m.WithEPSS)
	for _, c := range []int{
		m.KEV, m.Percentile, m.LowFriction, m.LEV, m.LEVNotPercentile, m.PercentileOrLEV, m.Any, m.LowFrictionAlone, m.NoVector,
	} {
		fmt.Fprintf(&b, " %s |", btCell(c, m.WithEPSS))
	}
	b.WriteString("\n")
	return b.String()
}

// btM3Header is the header of a table of M3 rows.
const btM3Header = "| Snapshot day | Group | CVEs | Added | Share | Lift |\n|---|---|---|---|---|---|\n"

// btLift is the share of the group g divided by the share of the group all,
// or n/a when either share is undefined or the share of all is zero.
func btLift(g, all btM3Group) string {
	if g.CVEs == 0 || all.Added == 0 {
		return btNoValue
	}
	return fmt.Sprintf("%.4f", float64(g.Added)/float64(g.CVEs)/(float64(all.Added)/float64(all.CVEs)))
}

// btRenderM3 writes the rows of M3 of one snapshot day. The lift is the share
// of a group divided by the share of the group All.
func btRenderM3(day string, m *btM3) string {
	var all btM3Group
	for _, g := range m.Groups {
		if g.Group == btGroupAll.Name {
			all = g
		}
	}
	var b strings.Builder
	for _, g := range m.Groups {
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %s | %s |\n", day, g.Group, g.CVEs, g.Added, btShare(g.Added, g.CVEs),
			btLift(g, all))
	}
	return b.String()
}

func btRenderM4Row(day string, m btM4) string {
	return fmt.Sprintf("| %s | %d | %d | %s | %s | %s | %s |\n", day, m.CatalogEntries, m.WithEPSS,
		btCell(m.LEV, m.WithEPSS), btCell(m.Percentile, m.WithEPSS), btCell(m.LowFriction, m.WithEPSS),
		btCell(m.Any, m.WithEPSS))
}

func btDayList(days []int) string {
	if len(days) == 0 {
		return "none"
	}
	parts := make([]string, len(days))
	for i, d := range days {
		parts[i] = btFormatDay(d)
	}
	return strings.Join(parts, ", ")
}

func btRenderWindow(b *strings.Builder, rep *btReport) {
	b.WriteString("# Backtest of the Exploitability Test\n\n")
	b.WriteString("C1: the KEV catalog lists the CVE with a dateAdded on or before the day. C2: the EPSS percentile " +
		"is at least the percentile cutoff. C3: the CVSS v3.x vector is a low-friction vector (PR:N, UI:N, AC:L). " +
		"C4: the LEV value is at least the LEV cutoff. An absent value satisfies no condition.\n\n")
	fmt.Fprintf(b, "D0 %s, D1 %s, %d EPSS files, %d missing days.\n\n", btFormatDay(rep.D0), btFormatDay(rep.D1),
		rep.EPSSFiles, len(rep.Missing))
	fmt.Fprintf(b, "Missing days: %s.\n\n", btDayList(rep.Missing))
	if len(rep.ModelChanges) == 0 {
		b.WriteString("EPSS model version changes: none.\n")
	}
	for _, c := range rep.ModelChanges {
		fmt.Fprintf(b, "EPSS model version change on %s: %s to %s.\n", c.Day, c.From, c.To)
	}
}

func btRenderInputs(b *strings.Builder, rep *btReport) {
	fmt.Fprintf(b, "\nKEV catalog: %d entries. KEV additions (dateAdded from %s to %s): %d.\n\n", rep.KEVEntries,
		btFormatDay(rep.D0+btAdditionsLag), btFormatDay(rep.D1), len(rep.Additions))
	read := map[int]bool{}
	years := make([]string, 0, len(rep.NVDYears))
	for _, y := range rep.NVDYears {
		read[y] = true
		years = append(years, fmt.Sprint(y))
	}
	var missing []string
	for y := btFirstNVDYear; y <= time.Unix(int64(rep.D1)*btSecondsPerDay, 0).UTC().Year(); y++ {
		if !read[y] {
			missing = append(missing, fmt.Sprint(y))
		}
	}
	if len(missing) == 0 {
		missing = []string{"none"}
	}
	fmt.Fprintf(b, "NVD feeds read: %s. Feed years missing: %s.\n\n", strings.Join(years, ", "), strings.Join(missing, ", "))
	b.WriteString("| Source of the vector | CVEs of the NVD feeds |\n|---|---|\n")
	for _, s := range rep.VectorSources {
		fmt.Fprintf(b, "| %s | %d |\n", s.Source, s.CVEs)
	}
	b.WriteString("\nLimit of C3: the vector is the vector of the NVD feeds as fetched, not the vector that NVD " +
		"held on the day read.\n")
}

func btRenderMeasures(b *strings.Builder, rep *btReport) {
	b.WriteString("\n## M1. Conditions Before a KEV Listing\n\n")
	for _, m := range rep.M1 {
		b.WriteString(btRenderM1(m) + "\n")
	}
	b.WriteString("## M2. Share of All CVEs That Each Condition Flags\n\n" + btM2Header("Snapshot day"))
	for _, s := range rep.Snapshots {
		b.WriteString(btRenderM2Row(s.Day, s.M2))
	}
	fmt.Fprintf(b, "\n## M3. KEV Listings After a Snapshot\n\nOver the CVEs with an EPSS row on or before the "+
		"snapshot day that the KEV catalog does not list on that day. Added is the count listed from the next "+
		"day to %d days after the snapshot day. Lift is the share divided by the share of the group All.\n\n", btHorizon)
	b.WriteString(btM3Header)
	for _, s := range rep.Snapshots {
		if s.M3 != nil {
			b.WriteString(btRenderM3(s.Day, s.M3))
		}
	}
	b.WriteString("\n## M4. Share of the KEV Catalog That Each Condition Covers\n\nShares are of the catalog " +
		"entries whose CVE has an EPSS row.\n\n| Snapshot day | Catalog entries | With an EPSS row | C4 | C2 | C3 " +
		"| Any of C2, C3, C4 |\n|---|---|---|---|---|---|---|\n")
	for _, s := range rep.Snapshots {
		b.WriteString(btRenderM4Row(s.Day, s.M4))
	}
	b.WriteString("\n## M5. Other Cutoffs\n\n")
	for _, m := range rep.M5M1 {
		b.WriteString(btRenderM1(m) + "\n")
	}
	fmt.Fprintf(b, "M2 on the last snapshot day, %s:\n\n%s", btFormatDay(rep.D1), btM2Header("Cutoffs"))
	for _, m := range rep.M5M2 {
		label := fmt.Sprintf("percentile %.2f, LEV %.2f", m.Cutoffs.Percentile, m.Cutoffs.LEV)
		b.WriteString(btRenderM2Row(label, m.M2))
	}
	fmt.Fprintf(b, "\n## M6. CVEs That the LEV Condition Adds\n\nCVEs that satisfy C4 and not C2 on at least one "+
		"snapshot day: %d. Of them, in the KEV catalog on D1 with a dateAdded after the first such snapshot day: %d.\n",
		rep.M6.CVEs, rep.M6.ListedAfter)
}

func btRenderLimits(b *strings.Builder, rep *btReport) {
	b.WriteString("\n## Limits\n\n")
	for _, m := range rep.M1 {
		fmt.Fprintf(b, "KEV additions with no EPSS row %d days before the listing: %d of %d.\n", m.K,
			m.Additions-m.WithEPSS, m.Additions)
	}
	if n := len(rep.Snapshots); n > 0 {
		last := rep.Snapshots[n-1].M2
		fmt.Fprintf(b, "CVEs with an EPSS row on D1 and no vector: %d of %d.\n", last.NoVector, last.WithEPSS)
	}
}

// btRenderReport writes the printed report of one run as Markdown.
func btRenderReport(rep *btReport) string {
	var b strings.Builder
	btRenderWindow(&b, rep)
	btRenderInputs(&b, rep)
	btRenderMeasures(&b, rep)
	if rep.M7 != nil {
		b.WriteString(btRenderM7(rep.M7))
	}
	btRenderLimits(&b, rep)
	return b.String()
}

func btWriteOutputs(dir string, rep *btReport) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	d0, d1 := btFormatDay(rep.D0), btFormatDay(rep.D1)
	for _, f := range []struct {
		name string
		v    any
	}{
		{btInputsJSON, btInputsRecord{Files: rep.Inputs}},
		{btAdditionsJSON, btAdditionsRecord{D0: d0, D1: d1, LeadDays: btLeadDays, Additions: rep.Additions}},
		{btSnapshotsJSON, btSnapshotsRecord{
			D0: d0, D1: d1, Cutoffs: btBaseCutoffs, HorizonDays: btHorizon, VectorSources: rep.VectorSources,
			Snapshots: rep.Snapshots, M5M2: rep.M5M2, M6: rep.M6,
		}},
	} {
		if err := btWriteJSON(filepath.Join(dir, f.name), f.v, true); err != nil {
			return fmt.Errorf("write %s: %w", f.name, err)
		}
	}
	if rep.M7 == nil {
		return nil
	}
	if err := btWriteJSON(filepath.Join(dir, btSweepJSON), rep.M7.record(), true); err != nil {
		return fmt.Errorf("write %s: %w", btSweepJSON, err)
	}
	return nil
}
