package main

// This file holds M7 of the backtest of the exploitability test: condition C4
// at other LEV cutoffs and with a bounded history window, over the snapshot
// days, the KEV additions and the KEV catalog on D1. It imports the Go
// standard library only and holds no network code.

import (
	"fmt"
	"slices"
	"strings"
)

const (
	// btSweepLead is the k of item 4 of M7: the values are read k days
	// before dateAdded.
	btSweepLead = 30
	btSweepJSON = "backtest_sweep.json"
	btWindowAll = "all"
)

// btWindow is a history window of the LEV value. The value on a day d takes
// the days i with d - Days < i <= d whose file holds the CVE. The window
// "all" (Days 0) takes every day from D0 to d.
type btWindow struct {
	Name string `json:"name"`
	Days int    `json:"days"`
}

// btGrid is the grid of M7: the history windows and the LEV cutoffs of C4.
type btGrid struct {
	Windows []btWindow `json:"windows"`
	Cutoffs []float64  `json:"lev_cutoffs"`
}

// btPublishedWindow is the window of the published rule, the LEV cutoff 0.50
// over the last 365 days. It is named so that a test can hold it equal to the
// window of the scoring code that applies the rule: a change of one without
// the other leaves the published figures on another rule.
var btPublishedWindow = btWindow{"365", 365}

// btSweepGrid is the grid that the -sweep flag computes.
var btSweepGrid = btGrid{
	Windows: []btWindow{{btWindowAll, 0}, btPublishedWindow, {"180", 180}, {"90", 90}},
	Cutoffs: []float64{0.10, 0.20, 0.30, 0.50, 0.70, 0.90},
}

// btHasRow reports whether a day has a row for the window. A day with fewer
// than Days days from D0 to it, counted with both ends, has none, so that a
// short history is not reported as a window of Days days.
func btHasRow(day, d0 int, w btWindow) bool {
	return w.Days == 0 || day-d0+1 >= w.Days
}

// btBaseDay returns the base day of the window on day d: the day whose
// running log sums are subtracted from those of d. It returns false when the
// window starts at D0, where the base sums are zero.
func btBaseDay(d, d0 int, w btWindow) (int, bool) {
	b := d - w.Days
	return b, w.Days > 0 && b >= d0
}

// btWindowLEV is the LEV value of the CVE i from the running log sums at the
// end of the day and at the end of the base day. A CVE that the base day does
// not hold yet has a base sum of zero.
func btWindowLEV(sums, base []float64, i int) float64 {
	b := 0.0
	if i < len(base) {
		b = base[i]
	}
	return btLEV(sums[i] - b)
}

// btM7Day is items 1 and 2 of M7 on one snapshot day that has a row. Horizon
// holds the groups C4, "C4 and not C2" and All, and is null when the snapshot
// day plus the horizon is after D1.
type btM7Day struct {
	Day      string      `json:"day"`
	WithEPSS int         `json:"cves_with_epss_row"`
	LEV      int         `json:"c4"`
	LEVNotC2 int         `json:"c4_and_not_c2"`
	Horizon  []btM3Group `json:"horizon_groups"`
}

// btM7Additions is item 4 of M7: the KEV additions read btSweepLead days
// before dateAdded on a day that has a row, and the count of them with C4 and
// with C2 or C4.
type btM7Additions struct {
	Read    int `json:"additions_read"`
	LEV     int `json:"c4"`
	C2OrLEV int `json:"c2_or_c4"`
}

// btM7Catalog is item 5 of M7: the catalog entries on D1 whose CVE has an
// EPSS row, and the count of them with C4.
type btM7Catalog struct {
	WithEPSS int `json:"catalog_entries_with_epss_row"`
	LEV      int `json:"c4"`
}

// btM7Summed is one group of item 3: the counts of item 2 summed over the
// snapshot days, and the count of distinct CVEs behind the summed count added
// within the horizon. A CVE added within the horizon of more than one
// snapshot day counts once for each such day in Added and once in
// DistinctAdded.
type btM7Summed struct {
	btM3Group
	DistinctAdded int `json:"distinct_cves_added_within_horizon"`
}

// btM7Cell is M7 for one LEV cutoff and one window. Summed is item 3: the
// groups of item 2 summed over the SummedDays snapshot days that have them.
// Catalog is null when D1 has no row for the window.
type btM7Cell struct {
	Cutoff     float64       `json:"lev_cutoff"`
	Window     string        `json:"window"`
	Days       []btM7Day     `json:"snapshot_days"`
	SummedDays int           `json:"summed_snapshot_days"`
	Summed     []btM7Summed  `json:"summed_horizon_groups"`
	Additions  btM7Additions `json:"kev_additions"`
	Catalog    *btM7Catalog  `json:"catalog_on_d1"`
}

// btSummedM3 returns the M3 counts of the summed groups, for the M3 table.
func btSummedM3(s []btM7Summed) []btM3Group {
	groups := make([]btM3Group, len(s))
	for gi := range s {
		groups[gi] = s[gi].btM3Group
	}
	return groups
}

// onDay returns the row of a snapshot day, or nil when the day has none.
func (c *btM7Cell) onDay(day string) *btM7Day {
	for i := range c.Days {
		if c.Days[i].Day == day {
			return &c.Days[i]
		}
	}
	return nil
}

// btM7Groups returns the empty groups of item 2 in their order.
func btM7Groups() []btM3Group {
	return []btM3Group{{Group: btGroupC4.Name}, {Group: btGroupC4NotC2.Name}, {Group: btGroupAll.Name}}
}

// btM7In returns whether a CVE not in the catalog is in each group of item 2,
// in the order of btM7Groups.
func btM7In(f btSweepFacts, lev bool) [3]bool {
	return [3]bool{lev, lev && !f.percentile, true}
}

// btSweep is the running state of M7 over the pass and its result. A
// windowed LEV value is the difference of two running log sums: the sum at
// the end of the day and the sum at the end of its base day. The sweep keeps
// the running sums of every CVE on the base days that a snapshot row needs,
// until that row is computed, and the full daily series of running sums for
// the CVEs of the KEV additions.
type btSweep struct {
	Grid btGrid
	// Cells is window-major: the cell of window wi and cutoff ci is at
	// wi*len(Cutoffs)+ci.
	Cells    []btM7Cell
	d0, d1   int
	snapDays map[int]bool
	saved    map[int][]float64 // base day -> the running log sums at its end
	need     map[int]int       // base day -> the count of snapshot rows that still read it
	adds     []btAddition
	readDay  []int
	addIndex []int        // the index of the CVE in the state, -1 before its first EPSS row
	series   [][]float64  // the running log sum of the CVE on each day, by day - D0
	readPct  []*float64   // the EPSS percentile on the read day, null with no EPSS row
	reads    [][]*float64 // by window: the LEV value read, null with no row or no EPSS row
	// added is by cell and by group of item 2: the indexes of the CVEs added
	// within the horizon of a snapshot day that has horizon groups.
	added [][3]map[int]bool
}

func btNewSweep(grid btGrid, kev map[string]int, d0, d1 int, adds []btAddition, snapDays []int) *btSweep {
	sw := &btSweep{
		Grid: grid, d0: d0, d1: d1, snapDays: map[int]bool{}, saved: map[int][]float64{}, need: map[int]int{},
		adds: adds, readPct: make([]*float64, len(adds)), reads: make([][]*float64, len(adds)),
	}
	for _, w := range grid.Windows {
		for _, c := range grid.Cutoffs {
			summed := make([]btM7Summed, 0, 3)
			for _, g := range btM7Groups() {
				summed = append(summed, btM7Summed{btM3Group: g})
			}
			sw.Cells = append(sw.Cells, btM7Cell{Cutoff: c, Window: w.Name, Summed: summed})
			sw.added = append(sw.added, [3]map[int]bool{{}, {}, {}})
		}
	}
	for _, s := range snapDays {
		sw.snapDays[s] = true
		for _, w := range grid.Windows {
			if b, ok := btBaseDay(s, d0, w); ok {
				sw.need[b]++
			}
		}
	}
	for ai, a := range adds {
		sw.readDay = append(sw.readDay, kev[a.CVE]-btSweepLead)
		sw.addIndex = append(sw.addIndex, -1)
		sw.series = append(sw.series, make([]float64, d1-d0+1))
		sw.reads[ai] = make([]*float64, len(grid.Windows))
	}
	return sw
}

func (sw *btSweep) cell(wi, ci int) *btM7Cell {
	return &sw.Cells[wi*len(sw.Grid.Cutoffs)+ci]
}

// base returns the running log sums of the base day of the window on day d,
// or nil when the window starts at D0.
func (sw *btSweep) base(d int, w btWindow) []float64 {
	if b, ok := btBaseDay(d, sw.d0, w); ok {
		return sw.saved[b]
	}
	return nil
}

// endOfDay runs after the pass has read the file of day d: it records the
// series of the KEV additions, keeps the sums of a base day, and computes the
// rows of a snapshot day.
func (sw *btSweep) endOfDay(st *btState, d int) {
	sw.recordAdditions(st, d)
	if sw.need[d] > 0 {
		sw.saved[d] = slices.Clone(st.logSum)
	}
	if sw.snapDays[d] {
		sw.snapshot(st, d)
	}
}

func (sw *btSweep) recordAdditions(st *btState, d int) {
	for ai := range sw.adds {
		if sw.addIndex[ai] < 0 {
			if i, ok := st.index[sw.adds[ai].CVE]; ok {
				sw.addIndex[ai] = i
			}
		}
		i := sw.addIndex[ai]
		if i < 0 {
			continue
		}
		sw.series[ai][d-sw.d0] = st.logSum[i]
		if d == sw.readDay[ai] {
			percentile := st.percentile[i]
			sw.readPct[ai] = &percentile
		}
	}
}

// btSweepFacts are what M7 reads of one CVE on one snapshot day with one window.
type btSweepFacts struct {
	lev                float64
	percentile, listed bool
	addedWithinHorizon bool
}

// btM7Acc collects the rows of one cell on one snapshot day.
type btM7Acc struct {
	day     btM7Day
	catalog btM7Catalog
}

func (a *btM7Acc) add(f btSweepFacts, lev bool) {
	a.day.WithEPSS++
	a.day.LEV += btCount(lev)
	a.day.LEVNotC2 += btCount(lev && !f.percentile)
	if f.listed {
		a.catalog.WithEPSS++
		a.catalog.LEV += btCount(lev)
		return
	}
	if a.day.Horizon == nil {
		return
	}
	for gi, in := range btM7In(f, lev) {
		if in {
			a.day.Horizon[gi].CVEs++
			a.day.Horizon[gi].Added += btCount(f.addedWithinHorizon)
		}
	}
}

// snapshot computes items 1 and 2 of M7 on snapshot day s, and item 5 when s
// is D1, for each window that has a row on s, then releases the base sums
// that no later row reads.
func (sw *btSweep) snapshot(st *btState, s int) {
	for wi, w := range sw.Grid.Windows {
		if btHasRow(s, sw.d0, w) {
			sw.snapshotWindow(st, s, wi)
		}
	}
	for _, w := range sw.Grid.Windows {
		if b, ok := btBaseDay(s, sw.d0, w); ok {
			sw.need[b]--
			if sw.need[b] == 0 {
				delete(sw.saved, b)
				delete(sw.need, b)
			}
		}
	}
}

func (sw *btSweep) snapshotWindow(st *btState, s, wi int) {
	accs := make([]btM7Acc, len(sw.Grid.Cutoffs))
	horizon := s+btHorizon <= sw.d1
	for ci := range accs {
		accs[ci].day.Day = btFormatDay(s)
		if horizon {
			accs[ci].day.Horizon = btM7Groups()
		}
	}
	base := sw.base(s, sw.Grid.Windows[wi])
	for i := range st.cves {
		f := btSweepFacts{
			lev:                btWindowLEV(st.logSum, base, i),
			percentile:         btMeetsPercentile(&st.percentile[i], btBaseCutoffs.Percentile),
			listed:             st.kevDay[i] <= s,
			addedWithinHorizon: st.kevDay[i] <= s+btHorizon,
		}
		counted := horizon && !f.listed && f.addedWithinHorizon
		for ci, c := range sw.Grid.Cutoffs {
			lev := btMeetsLEV(&f.lev, c)
			accs[ci].add(f, lev)
			if counted {
				sw.noteAdded(wi*len(sw.Grid.Cutoffs)+ci, i, btM7In(f, lev))
			}
		}
	}
	for ci := range accs {
		cell := sw.cell(wi, ci)
		cell.Days = append(cell.Days, accs[ci].day)
		if s == sw.d1 {
			catalog := accs[ci].catalog
			cell.Catalog = &catalog
		}
	}
}

// noteAdded records the CVE i, added within the horizon of a snapshot day, in
// each group of the cell that holds it.
func (sw *btSweep) noteAdded(cell, i int, in [3]bool) {
	for gi, ok := range in {
		if ok {
			sw.added[cell][gi][i] = true
		}
	}
}

// finish computes items 3 and 4 of M7 after the pass.
func (sw *btSweep) finish() {
	for ci := range sw.Cells {
		c := &sw.Cells[ci]
		for _, d := range c.Days {
			if d.Horizon == nil {
				continue
			}
			c.SummedDays++
			for gi, g := range d.Horizon {
				c.Summed[gi].CVEs += g.CVEs
				c.Summed[gi].Added += g.Added
			}
		}
		for gi := range c.Summed {
			c.Summed[gi].DistinctAdded = len(sw.added[ci][gi])
		}
	}
	for ai := range sw.adds {
		for wi, w := range sw.Grid.Windows {
			if btHasRow(sw.readDay[ai], sw.d0, w) {
				sw.readAddition(ai, wi)
			}
		}
	}
}

// readAddition reads the KEV addition ai with the window wi on its read day,
// from the series of its running log sums.
func (sw *btSweep) readAddition(ai, wi int) {
	r := sw.readDay[ai]
	if sw.readPct[ai] != nil {
		sum := sw.series[ai][r-sw.d0]
		if b, ok := btBaseDay(r, sw.d0, sw.Grid.Windows[wi]); ok {
			sum -= sw.series[ai][b-sw.d0]
		}
		lev := btLEV(sum)
		sw.reads[ai][wi] = &lev
	}
	percentile := btMeetsPercentile(sw.readPct[ai], btBaseCutoffs.Percentile)
	for ci, c := range sw.Grid.Cutoffs {
		lev := btMeetsLEV(sw.reads[ai][wi], c)
		a := &sw.cell(wi, ci).Additions
		a.Read++
		a.LEV += btCount(lev)
		a.C2OrLEV += btCount(percentile || lev)
	}
}

// btSweepRecord is backtest_sweep.json.
type btSweepRecord struct {
	D0               string     `json:"d0"`
	D1               string     `json:"d1"`
	PercentileCutoff float64    `json:"epss_percentile_cutoff"`
	HorizonDays      int        `json:"horizon_days"`
	LeadDays         int        `json:"lead_days"`
	Grid             btGrid     `json:"grid"`
	Cells            []btM7Cell `json:"cells"`
}

func (sw *btSweep) record() btSweepRecord {
	return btSweepRecord{
		D0: btFormatDay(sw.d0), D1: btFormatDay(sw.d1), PercentileCutoff: btBaseCutoffs.Percentile,
		HorizonDays: btHorizon, LeadDays: btSweepLead, Grid: sw.Grid, Cells: sw.Cells,
	}
}

func btWindowText(name string) string {
	if name == btWindowAll {
		return btWindowAll
	}
	return name + " days"
}

// btRenderM7 writes M7: one summary row per cell, then the tables of each cell.
func btRenderM7(sw *btSweep) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n## M7. Other LEV Cutoffs and History Windows\n\nFor a window of w days, the LEV value of a "+
		"CVE on a day d is 1 - the product of (1 - epss/30) over the days i with d - w < i <= d whose file holds the CVE. The "+
		"window all takes every day from D0 to d. A snapshot day or a read day with fewer than w days from D0 to "+
		"it, counted with both ends, has no row for the window. C4 holds when the LEV value with the window is at "+
		"least the LEV cutoff. C2 keeps the EPSS percentile cutoff %.2f. Added is the count listed from the next "+
		"day to %d days after the snapshot day, over the CVEs with an EPSS row that the KEV catalog does not list "+
		"on the snapshot day. Lift is the share divided by the share of the group All. A summed row adds the counts "+
		"of the snapshot days, so a CVE counts once for each snapshot day on which it is in the group. KEV "+
		"additions are read %d days before dateAdded.\n\n", btBaseCutoffs.Percentile, btHorizon, btSweepLead)
	b.WriteString("| LEV cutoff | Window | C4 on D1 | C4 and not C2 on D1 | Catalog with C4 on D1 " +
		"| C4 and not C2, summed CVEs | Added | Lift | KEV additions read | C4 | C2 or C4 |\n" +
		"|---|---|---|---|---|---|---|---|---|---|---|\n")
	d1 := btFormatDay(sw.d1)
	for ci := range sw.Cells {
		c := &sw.Cells[ci]
		onD1, notC2 := btNoValue, btNoValue
		if d := c.onDay(d1); d != nil {
			onD1, notC2 = btShare(d.LEV, d.WithEPSS), btShare(d.LEVNotC2, d.WithEPSS)
		}
		catalog := btNoValue
		if c.Catalog != nil {
			catalog = btShare(c.Catalog.LEV, c.Catalog.WithEPSS)
		}
		g := c.Summed[1]
		fmt.Fprintf(&b, "| %.2f | %s | %s | %s | %s | %d | %d | %s | %d | %s | %s |\n", c.Cutoff,
			btWindowText(c.Window), onD1, notC2, catalog, g.CVEs, g.Added, btLift(g.btM3Group, c.Summed[2].btM3Group),
			c.Additions.Read,
			btShare(c.Additions.LEV, c.Additions.Read), btShare(c.Additions.C2OrLEV, c.Additions.Read))
	}
	for ci := range sw.Cells {
		btRenderM7Cell(&b, &sw.Cells[ci])
	}
	return b.String()
}

func btRenderM7Cell(b *strings.Builder, c *btM7Cell) {
	fmt.Fprintf(b, "\n### LEV Cutoff %.2f, Window %s\n\n", c.Cutoff, btWindowText(c.Window))
	b.WriteString("| Snapshot day | CVEs with an EPSS row | C4 | C4 and not C2 |\n|---|---|---|---|\n")
	for _, d := range c.Days {
		fmt.Fprintf(b, "| %s | %d | %s | %s |\n", d.Day, d.WithEPSS, btCell(d.LEV, d.WithEPSS),
			btCell(d.LEVNotC2, d.WithEPSS))
	}
	b.WriteString("\n" + btM3Header)
	for _, d := range c.Days {
		if d.Horizon != nil {
			b.WriteString(btRenderM3(d.Day, &btM3{Groups: d.Horizon}))
		}
	}
	b.WriteString(btRenderM3(fmt.Sprintf("Summed over %d snapshot days", c.SummedDays), &btM3{Groups: btSummedM3(c.Summed)}))
	fmt.Fprintf(b, "\nDistinct CVEs behind the summed count added: %s %d, %s %d, %s %d.\n", c.Summed[0].Group,
		c.Summed[0].DistinctAdded, c.Summed[1].Group, c.Summed[1].DistinctAdded, c.Summed[2].Group,
		c.Summed[2].DistinctAdded)
	fmt.Fprintf(b, "\nKEV additions read on a day with a row: %d. C4: %s. C2 or C4: %s.\n", c.Additions.Read,
		btCell(c.Additions.LEV, c.Additions.Read), btCell(c.Additions.C2OrLEV, c.Additions.Read))
	if c.Catalog == nil {
		b.WriteString("D1 has no row for this window.\n")
		return
	}
	fmt.Fprintf(b, "Catalog entries on D1 with an EPSS row: %d. C4: %s.\n", c.Catalog.WithEPSS,
		btCell(c.Catalog.LEV, c.Catalog.WithEPSS))
}
