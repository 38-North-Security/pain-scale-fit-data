package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// Study 5 of the validation plan compares the adjusted score (score A) with
// scores that leave out reachability and exploitability (scores B to F), and
// with scores C and D under a requirement limit (scores C-R and D-R). Each
// score is a raw scalar that is divided by maxImpactScalar and clamped to
// [0, 1] before the word thresholds cut it, as the fit cuts the adjusted
// score.

// study5Sets lists the labeled sets in the order they are read. They hold the
// 135 findings of the study, and no id is in two of them. The quadrant set is
// not read: its four findings are golden findings, which the tests check
// against the files.
var study5Sets = []string{setGolden, setExposure, setNonHost, setProbe}

// study5VectorsSuffix follows the set name in the file of its findings.
const study5VectorsSuffix = "_vectors.json"

const (
	// study5RatingsFile holds the Study 5 panel labels, {rater: {id: word}}.
	study5RatingsFile = "study5_ratings.json"
	// study5Raters is the size of the Study 5 panel.
	study5Raters = 4
	// study5LabelVotes is the number of raters that must choose a level for
	// it to be the panel label. A finding with no such level has no label.
	study5LabelVotes = 3
	// study5FindingCount is the number of distinct findings in the sets.
	study5FindingCount = 135
	// study5ImpactDivisor turns the Impact sub score into the base of scores
	// C and F: Impact * 10 / 6.1, not above 10.
	study5ImpactDivisor = 6.1
	// study5CrossTenantTerm is the cross-tenant data-access term. It is added
	// when a finding declares a cross-tenant read and its classification
	// carries a High confidentiality requirement, and it does not raise the
	// scalar above maxImpactScalar.
	study5CrossTenantTerm = 5.0
)

// The names of the scores. A name that ends in study5LimitSuffix is a score
// under the requirement limit.
const (
	study5ScoreA      = "A"
	study5ScoreB      = "B"
	study5ScoreC      = "C"
	study5ScoreD      = "D"
	study5ScoreE      = "E"
	study5ScoreF      = "F"
	study5LimitSuffix = "-R"
	study5ScoreCR     = study5ScoreC + study5LimitSuffix
	study5ScoreDR     = study5ScoreD + study5LimitSuffix
)

// The seven asset classifications of the frozen model.
const (
	study5ClassBoundary     = "Boundary Asset"
	study5ClassIdentity     = "ID, Secrets & Control"
	study5ClassMultiTenant  = "Multi-Tenant Federal Data Store"
	study5ClassSingleTenant = "Single-Tenant Federal Data Store"
	study5ClassFedProc      = "Fed Processing"
	study5ClassNonFedProc   = "Non-Fed Processing"
	study5ClassAncillary    = "Ancillary"
)

// The severity words that select an assumed vector, and the CVSS version
// prefixes the vector reader accepts.
const (
	study5SeverityCritical = "critical"
	study5SeverityHigh     = "high"
	study5SeverityMedium   = "medium"
	study5SeverityLow      = "low"
	study5SeverityInfo     = "info"
	study5CVSS30           = "CVSS:3.0"
	study5CVSS31           = "CVSS:3.1"
)

// The words of the report.
const (
	study5NoLabel         = "none"
	study5NotAvailable    = "n/a"
	study5IsCandidate     = "candidate"
	study5IsNotCandidate  = "not a candidate"
	study5RaterAssessor   = "3pao"
	study5RaterMission    = "mission"
	study5RaterRedTeam    = "redteam"
	study5RaterProgramOff = "pmo"
)

// study5RaterNames are the four raters of the published panel labels. The
// Study 5 panel is the same four personas, under the same keys.
var study5RaterNames = []string{study5RaterAssessor, study5RaterMission, study5RaterRedTeam, study5RaterProgramOff}

// The assumed CVSS v3.1 vectors of the frozen model. A finding with no CVSS
// score and no vector that parses takes the vector of its severity word. A
// finding with no word takes the high vector.
const (
	study5AssumedCritical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
	study5AssumedHigh     = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
	study5AssumedMedium   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
	study5AssumedLow      = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
	study5AssumedNoWord   = study5AssumedHigh
)

// study5Class is one asset classification of the frozen model: its offset
// and whether its confidentiality, integrity and availability requirements
// are High.
type study5Class struct {
	offset                         float64
	confHigh, integHigh, availHigh bool
}

// anyHigh reports whether one of the three requirements is High. Under the
// requirement limit, a finding on a classification without one is not
// classified above disruptive.
func (c study5Class) anyHigh() bool { return c.confHigh || c.integHigh || c.availHigh }

// study5Classes are the seven asset classifications of the frozen model.
var study5Classes = map[string]study5Class{
	study5ClassBoundary:     {offset: 2.5, confHigh: true, integHigh: true},
	study5ClassIdentity:     {offset: 2.0, confHigh: true, integHigh: true, availHigh: true},
	study5ClassMultiTenant:  {offset: 2.0, confHigh: true, integHigh: true, availHigh: true},
	study5ClassSingleTenant: {offset: 1.0, confHigh: true, integHigh: true},
	study5ClassFedProc:      {offset: 0.0, integHigh: true},
	study5ClassNonFedProc:   {offset: -1.0},
	study5ClassAncillary:    {offset: -2.0},
}

// study5Proximate is one enabled proximate-vulnerability signal of the
// frozen model: its name, its predicate as the model states it, its offset,
// its cap (negative for no cap) and the same predicate over a finding's
// facts.
type study5Proximate struct {
	name      string
	predicate string
	offset    float64
	capOffset float64
	fires     func(f study5Finding) bool
}

// study5ProximateSignals are the enabled proximate signals, in the order the
// model adds them.
var study5ProximateSignals = []study5Proximate{
	{"Co-located High+ density", "five or more vulnerabilities of High severity or above on the asset", 0.25, 1.0,
		func(f study5Finding) bool { return f.HighSevDensity >= 5 }},
	{"CWE pair (RCE + LPE)", "a remote code execution and a local privilege escalation on the asset", 0.5, -1,
		func(f study5Finding) bool { return f.HasRCEPlusLPE }},
	{"Product-family cluster", "three or more vulnerabilities in one product family on the asset", 0.25, -1,
		func(f study5Finding) bool { return f.ProductClusterSize >= 3 }},
}

// The CVSS v3.1 base metric weights (specification section 7.4). PR has one
// table for scope unchanged and one for scope changed.
var (
	study5AV  = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
	study5AC  = map[string]float64{"L": 0.77, "H": 0.44}
	study5PRU = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	study5PRC = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
	study5UI  = map[string]float64{"N": 0.85, "R": 0.62}
	study5CIA = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
)

// study5Allowed maps each base metric to its allowed values.
var study5Allowed = map[string]map[string]float64{
	"AV": study5AV, "AC": study5AC, "PR": study5PRU, "UI": study5UI,
	"S": {"U": 0, "C": 0}, "C": study5CIA, "I": study5CIA, "A": study5CIA,
}

// study5ParseVector reads the eight base metrics of a CVSS v3.0 or v3.1
// vector. Temporal and environmental metrics are ignored.
func study5ParseVector(s string) (map[string]string, error) {
	parts := strings.Split(strings.TrimSpace(s), "/")
	if parts[0] != study5CVSS30 && parts[0] != study5CVSS31 {
		return nil, fmt.Errorf("vector %q is not a CVSS v3.0 or v3.1 vector", s)
	}
	metrics := make(map[string]string, len(parts)-1)
	for _, p := range parts[1:] {
		if p == "" {
			continue
		}
		k, v, ok := strings.Cut(p, ":")
		if _, dup := metrics[k]; !ok || k == "" || v == "" || dup {
			return nil, fmt.Errorf("vector %q has a malformed or repeated metric %q", s, p)
		}
		metrics[k] = v
	}
	for k, allowed := range study5Allowed {
		if _, ok := allowed[metrics[k]]; !ok {
			return nil, fmt.Errorf("vector %q has no valid %s metric", s, k)
		}
	}
	return metrics, nil
}

// study5Impact returns the CVSS v3.1 Impact sub score. A scope-changed
// vector with little impact has a negative sub score.
func study5Impact(m map[string]string) float64 {
	iss := 1.0 - (1.0-study5CIA[m["C"]])*(1.0-study5CIA[m["I"]])*(1.0-study5CIA[m["A"]])
	if m["S"] == "C" {
		return 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	return 6.42 * iss
}

// study5BaseScore returns the CVSS v3.1 base score, rounded up to one
// decimal.
func study5BaseScore(m map[string]string) float64 {
	impact := study5Impact(m)
	if impact <= 0 {
		return 0
	}
	pr := study5PRU[m["PR"]]
	if m["S"] == "C" {
		pr = study5PRC[m["PR"]]
	}
	exploitability := 8.22 * study5AV[m["AV"]] * study5AC[m["AC"]] * pr * study5UI[m["UI"]]
	if m["S"] == "C" {
		return study5RoundUp(math.Min(1.08*(impact+exploitability), 10.0))
	}
	return study5RoundUp(math.Min(impact+exploitability, 10.0))
}

// study5RoundUp is the Roundup function of CVSS v3.1: the smallest number
// with one decimal place that is not below the input.
func study5RoundUp(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000.0
	}
	return (math.Floor(float64(i)/10000.0) + 1.0) / 10.0
}

// study5Finding is the part of one labeled finding that the scores read.
// Adjusted is score A, the scalar of the frozen model.
type study5Finding struct {
	ID                      string  `json:"id"`
	Title                   string  `json:"title"`
	Classification          string  `json:"classification"`
	CVSSBase                float64 `json:"cvss_base"`
	Vector                  string  `json:"vector"`
	ScannerSeverity         string  `json:"scanner_severity"`
	ScannerSeverityReported bool    `json:"scanner_severity_reported"`
	HighSevDensity          int     `json:"high_sev_density"`
	ProductClusterSize      int     `json:"product_cluster_size"`
	HasRCEPlusLPE           bool    `json:"has_rce_plus_lpe"`
	CrossTenantAccess       bool    `json:"cross_tenant_access"`
	Adjusted                float64 `json:"adjusted"`

	set string // the labeled set the row was read from
}

// study5ScoredVector returns the vector a finding is scored from: its own
// vector when it carries a CVSS score or a vector that parses, else the
// assumed vector of its severity word.
func study5ScoredVector(f study5Finding) string {
	if f.CVSSBase > 0 {
		return f.Vector
	}
	if _, err := study5ParseVector(f.Vector); err == nil {
		return f.Vector
	}
	return study5AssumedVector(f.ScannerSeverity, f.ScannerSeverityReported)
}

// study5AssumedVector maps a severity word to its assumed vector. An info
// that the scanner reported takes the low vector. An info that no scanner
// reported, an empty word and an unknown word are no word.
func study5AssumedVector(word string, reported bool) string {
	switch strings.ToLower(word) {
	case study5SeverityCritical:
		return study5AssumedCritical
	case study5SeverityHigh:
		return study5AssumedHigh
	case study5SeverityMedium:
		return study5AssumedMedium
	case study5SeverityLow:
		return study5AssumedLow
	case study5SeverityInfo:
		if reported {
			return study5AssumedLow
		}
	}
	return study5AssumedNoWord
}

// study5Scores holds the raw scalars of scores A to F for one finding.
// Scores C-R and D-R take the scalars of C and D.
type study5Scores struct{ a, b, c, d, e, f float64 }

// study5ScoreNames lists the scores of the study in report order.
var study5ScoreNames = []string{
	study5ScoreA, study5ScoreB, study5ScoreC, study5ScoreD, study5ScoreE, study5ScoreF, study5ScoreCR, study5ScoreDR,
}

// study5CandidateNames lists, in the order of the plan, the scores that the
// verdict grades against score A and among which the score with the most
// exact matches is chosen.
var study5CandidateNames = []string{study5ScoreB, study5ScoreC, study5ScoreD, study5ScoreCR, study5ScoreDR}

// value returns the raw scalar of the named score.
func (s study5Scores) value(name string) float64 {
	switch strings.TrimSuffix(name, study5LimitSuffix) {
	case study5ScoreA:
		return s.a
	case study5ScoreB:
		return s.b
	case study5ScoreC:
		return s.c
	case study5ScoreD:
		return s.d
	case study5ScoreE:
		return s.e
	case study5ScoreF:
		return s.f
	}
	return math.NaN()
}

// study5Score computes scores A to F for one finding.
//
//   - The base of B and E is the stored CVSS score, or the CVSS v3.1 base
//     score of the scored vector when no score is stored.
//   - The base of D is the Impact sub score of the scored vector, not below
//     0. The base of C and F is that value * 10 / 6.1, not above 10.
//   - B, C and D add to their base the classification offset, the proximate
//     offsets and the cross-tenant term. E and F add nothing.
func study5Score(f study5Finding) (study5Scores, error) {
	class, ok := study5Classes[f.Classification]
	if !ok {
		return study5Scores{}, fmt.Errorf("finding %s: unknown classification %q", f.ID, f.Classification)
	}
	metrics, err := study5ParseVector(study5ScoredVector(f))
	if err != nil {
		return study5Scores{}, fmt.Errorf("finding %s: scored vector: %w", f.ID, err)
	}
	base := f.CVSSBase
	if base <= 0 {
		base = study5BaseScore(metrics)
	}
	impact := math.Max(study5Impact(metrics), 0)
	scaled := math.Min(impact*10/study5ImpactDivisor, 10)
	return study5Scores{
		a: f.Adjusted,
		b: study5WithTerms(f, class, base),
		c: study5WithTerms(f, class, scaled),
		d: study5WithTerms(f, class, impact),
		e: base,
		f: scaled,
	}, nil
}

// study5WithTerms adds the terms of scores B, C and D to a base, in the
// order the model adds them. A positive classification offset is multiplied
// by base / 10, and a negative one is added unscaled. A proximate offset is
// held at its cap. The cross-tenant term does not raise the scalar above
// maxImpactScalar.
func study5WithTerms(f study5Finding, class study5Class, base float64) float64 {
	v := base + study5RoleOffset(class.offset, base)
	return study5AddCrossTenant(study5AddProximate(v, f), f, class)
}

// study5RoleOffset returns an asset-role offset as the model applies it to a
// base: a positive offset multiplied by base / 10, and a negative one
// unscaled.
func study5RoleOffset(offset, base float64) float64 {
	if offset > 0 {
		return offset * clamp01(base/10.0)
	}
	return offset
}

// study5AddProximate adds to v each proximate offset that fires for the
// finding, held at its cap, one at a time in the order the model adds them.
func study5AddProximate(v float64, f study5Finding) float64 {
	for _, p := range study5ProximateSignals {
		if !p.fires(f) {
			continue
		}
		off := p.offset
		if p.capOffset >= 0 && off > p.capOffset {
			off = p.capOffset
		}
		v += off
	}
	return v
}

// study5AddCrossTenant adds the cross-tenant term to v when the finding
// declares a cross-tenant read and its classification carries a High
// confidentiality requirement. The term does not raise v above
// maxImpactScalar.
func study5AddCrossTenant(v float64, f study5Finding, class study5Class) float64 {
	if f.CrossTenantAccess && class.confHigh {
		t := study5CrossTenantTerm
		if v+t > maxImpactScalar {
			t = maxImpactScalar - v
		}
		if t > 0 {
			v += t
		}
	}
	return v
}

// study5Norm normalizes a raw scalar as the fit does.
func study5Norm(v float64) float64 { return clamp01(v / maxImpactScalar) }

// study5ReadSets reads the file <set>_vectors.json of each set of study5Sets,
// in that order, into rows of type T. idOf returns the id of a row, and tag
// records on a row the set it was read from. It fails when an id is in two
// sets, or in one set twice, and unless the sets hold study5FindingCount
// distinct ids.
func study5ReadSets[T any](dir string, idOf func(T) string, tag func(*T, string)) ([]T, error) {
	var out []T
	seen := map[string]string{}
	for _, set := range study5Sets {
		path := filepath.Join(dir, set+study5VectorsSuffix)
		b, err := os.ReadFile(path) // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		var rows []T
		if err := json.Unmarshal(b, &rows); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		for i := range rows {
			id := idOf(rows[i])
			if prev, dup := seen[id]; dup {
				return nil, fmt.Errorf("finding %s is in both the %s set and the %s set", id, prev, set)
			}
			seen[id] = set
			tag(&rows[i], set)
		}
		out = append(out, rows...)
	}
	if len(out) != study5FindingCount {
		return nil, fmt.Errorf("the labeled sets hold %d distinct findings, want %d", len(out), study5FindingCount)
	}
	return out, nil
}

// readStudy5Findings reads the labeled sets for the scores of the study.
func readStudy5Findings(dir string) ([]study5Finding, error) {
	return study5ReadSets(dir,
		func(f study5Finding) string { return f.ID },
		func(f *study5Finding, set string) { f.set = set })
}

// study5Label is the Study 5 panel label of one finding: the rank that
// study5LabelVotes or more raters chose, or -1 when no level has that many.
// counts is the number of raters per rank, for the Fleiss kappa.
type study5Label struct {
	rank   int
	twoTwo bool // the raters split two against two
	counts [4]int
}

// study5LabelOf derives the panel label from the vote counts.
func study5LabelOf(counts [4]int) study5Label {
	l := study5Label{rank: -1, counts: counts}
	pairs := 0
	for r, c := range counts {
		if c >= study5LabelVotes {
			l.rank = r
		}
		if c == 2 {
			pairs++
		}
	}
	l.twoTwo = pairs == 2
	return l
}

// readStudy5Labels reads the panel labels of the given ids from the label
// file name in dir: the file of one arm of the panel. It fails as
// readStudy5Ranks fails, and it does not fall back to any other labels.
func readStudy5Labels(dir, name string, ids []string) (map[string]study5Label, error) {
	ranks, err := readStudy5Ranks(dir, name, ids)
	if err != nil {
		return nil, err
	}
	return study5LabelsOf(ranks, ids), nil
}

// readStudy5Ranks reads the label file name in dir, {rater: {id: word}}, and
// returns the rank that each rater gives each of the given ids. It fails
// when the file is absent, when the raters are not the four published
// raters, when the file labels an id that is not one of the given ids, and
// when a rater has no label or an unknown word for an id.
func readStudy5Ranks(dir, name string, ids []string) (map[string]map[string]int, error) {
	path := filepath.Join(dir, name)
	b, err := os.ReadFile(path) // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
	if err != nil {
		return nil, fmt.Errorf("read the Study 5 panel labels: %w", err)
	}
	var ratings map[string]map[string]string
	if err := json.Unmarshal(b, &ratings); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := checkStudy5Ratings(ratings, ids); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	ranks := make(map[string]map[string]int, len(study5RaterNames))
	for _, r := range study5RaterNames {
		ranks[r] = make(map[string]int, len(ids))
	}
	for _, id := range ids {
		for _, r := range study5RaterNames {
			raw, ok := ratings[r][id]
			word := strings.ToLower(strings.TrimSpace(raw))
			if !ok || word == "" {
				return nil, fmt.Errorf("%s: rater %q has no label for %s", path, r, id)
			}
			rank, known := wordRank[word]
			if !known {
				return nil, fmt.Errorf("%s: rater %q has the unknown word %q for %s", path, r, raw, id)
			}
			ranks[r][id] = rank
		}
	}
	return ranks, nil
}

// study5LabelsOf derives the panel label of each id from the rank that each
// rater gives it.
func study5LabelsOf(ranks map[string]map[string]int, ids []string) map[string]study5Label {
	labels := make(map[string]study5Label, len(ids))
	for _, id := range ids {
		var counts [4]int
		for _, r := range study5RaterNames {
			counts[ranks[r][id]]++
		}
		labels[id] = study5LabelOf(counts)
	}
	return labels
}

// checkStudy5Ratings refuses a panel that is not the four published raters,
// and an id that is not one of the given ids.
func checkStudy5Ratings(ratings map[string]map[string]string, ids []string) error {
	if len(ratings) != study5Raters {
		return fmt.Errorf("%d raters, want the %d raters %s", len(ratings), study5Raters, strings.Join(study5RaterNames, ", "))
	}
	known := make(map[string]bool, len(ids))
	for _, id := range ids {
		known[id] = true
	}
	raters := make([]string, 0, len(ratings))
	for r := range ratings {
		raters = append(raters, r)
	}
	sort.Strings(raters)
	for _, r := range raters {
		if !slices.Contains(study5RaterNames, r) {
			return fmt.Errorf("rater %q is not one of the raters %s", r, strings.Join(study5RaterNames, ", "))
		}
		labeled := make([]string, 0, len(ratings[r]))
		for id := range ratings[r] {
			labeled = append(labeled, id)
		}
		sort.Strings(labeled)
		for _, id := range labeled {
			if !known[id] {
				return fmt.Errorf("rater %q labels %s, which is not one of the %d findings", r, id, len(ids))
			}
		}
	}
	return nil
}

// study5PublishedSet returns the published panel labels of one set: the
// consensus of its ratings with its adjudication file. It fails when the
// consensus leaves any finding with a provisional label, which happens when
// the adjudication file is absent, malformed or silent on a tie.
func study5PublishedSet(dir, set string) ([]labeledPoint, error) {
	vectors, err := readFitVectors(filepath.Join(dir, set+"_vectors.json"))
	if err != nil {
		return nil, err
	}
	ratings, err := readRatings(filepath.Join(dir, set+"_ratings.json"))
	if err != nil {
		return nil, fmt.Errorf("set %s: %w", set, err)
	}
	adj := filepath.Join(dir, adjudicationFile(set))
	points, _, provisional, err := buildConsensus(vectors, ratings, readAdjudication(adj))
	if err != nil {
		return nil, fmt.Errorf("set %s: %w", set, err)
	}
	if len(provisional) > 0 {
		return nil, fmt.Errorf("set %s: no published label for %s, because %s does not rule on the tie",
			set, strings.Join(provisional, ", "), adj)
	}
	return points, nil
}

// study5PublishedLabels returns the published panel label of every finding.
func study5PublishedLabels(dir string) (map[string]int, error) {
	labels := map[string]int{}
	for _, set := range study5Sets {
		points, err := study5PublishedSet(dir, set)
		if err != nil {
			return nil, err
		}
		for _, p := range points {
			labels[p.id] = p.rank
		}
	}
	return labels, nil
}

// study5Row joins one finding with its scores, its Study 5 panel label and
// its published panel label.
type study5Row struct {
	finding   study5Finding
	scores    study5Scores
	label     study5Label
	published int
}

// loadStudy5 reads the findings, the Study 5 panel labels and the published
// panel labels, and computes every score.
func loadStudy5(dir string) ([]study5Row, error) {
	findings, err := readStudy5Findings(dir)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(findings))
	for i, f := range findings {
		ids[i] = f.ID
	}
	labels, err := readStudy5Labels(dir, study5RatingsFile, ids)
	if err != nil {
		return nil, err
	}
	published, err := study5PublishedLabels(dir)
	if err != nil {
		return nil, err
	}
	rows := make([]study5Row, 0, len(findings))
	for _, f := range findings {
		s, err := study5Score(f)
		if err != nil {
			return nil, err
		}
		p, ok := published[f.ID]
		if !ok {
			return nil, fmt.Errorf("finding %s has no published label", f.ID)
		}
		rows = append(rows, study5Row{finding: f, scores: s, label: labels[f.ID], published: p})
	}
	return rows, nil
}

// study5Point is one finding as the fit reads it under the named score. A
// requirement-limited score marks a finding on a classification with no High
// requirement as limited, so the fit does not predict it above disruptive.
func study5Point(r study5Row, name string) labeledPoint {
	limited := strings.HasSuffix(name, study5LimitSuffix) && !study5Classes[r.finding.Classification].anyHigh()
	return labeledPoint{
		id: r.finding.ID, title: r.finding.Title,
		norm: study5Norm(r.scores.value(name)), rank: r.label.rank, limited: limited,
	}
}

// study5Points returns the labeled findings under the named score. A finding
// with no Study 5 panel label is left out.
func study5Points(rows []study5Row, name string) []labeledPoint {
	points := make([]labeledPoint, 0, len(rows))
	for _, r := range rows {
		if r.label.rank >= 0 {
			points = append(points, study5Point(r, name))
		}
	}
	return points
}

// study5Splits returns the ids of the findings with no Study 5 panel label
// and the number of them that are a two-against-two split.
func study5Splits(rows []study5Row) (ids []string, twoTwo int) {
	for _, r := range rows {
		if r.label.rank >= 0 {
			continue
		}
		ids = append(ids, r.finding.ID)
		if r.label.twoTwo {
			twoTwo++
		}
	}
	return ids, twoTwo
}

// study5Fit holds the figures of one score at one triple. feasible is false
// when no triple meets the zero-underestimate condition.
type study5Fit struct {
	feasible                 bool
	t                        triple
	exact, over, under, loss int
	loo                      float64
}

// study5At returns the figures of a triple, with no leave-one-out figure.
func study5At(points []labeledPoint, t triple) study5Fit {
	loss, mismatch := score(points, t)
	under := underCalls(points, t)
	return study5Fit{
		feasible: true, t: t, exact: len(points) - mismatch,
		over: mismatch - under, under: under, loss: loss, loo: math.NaN(),
	}
}

// study5FitZeroUnder fits the thresholds with no underestimate permitted. A
// limited finding labeled debilitating cannot be predicted at its label, so
// a set that holds one has no such fit.
func study5FitZeroUnder(points []labeledPoint) study5Fit {
	if len(points) == 0 {
		return study5Fit{loo: math.NaN()}
	}
	t, ordinal, _ := fitBestConstrained(points)
	if ordinal == math.MaxInt {
		return study5Fit{loo: math.NaN()}
	}
	f := study5At(points, t)
	f.loo = loocvConstrained(points)
	return f
}

// study5FitFree fits the thresholds with underestimates permitted.
func study5FitFree(points []labeledPoint) study5Fit {
	if len(points) == 0 {
		return study5Fit{loo: math.NaN()}
	}
	t, _ := fitBest(points)
	f := study5At(points, t)
	f.loo = loocv(points)
	return f
}

// study5Fitter holds the two fits that the report prints for a score.
// zeroUnder fits with no underestimate permitted, and free fits with
// underestimates permitted. The command passes study5CommandFits. A test of
// the layout and the counts of the report passes a fit that costs less,
// because the report fits the thresholds dozens of times over the 135
// findings.
type study5Fitter struct {
	zeroUnder, free func([]labeledPoint) study5Fit
}

// study5CommandFits returns the fits of the study5 command: study5FitZeroUnder
// and study5FitFree, each with its leave-one-out figure.
func study5CommandFits() study5Fitter {
	return study5Fitter{zeroUnder: study5FitZeroUnder, free: study5FitFree}
}

// study5NoFitIDs returns the limited findings labeled debilitating. Each of
// them makes the zero-underestimate fit impossible.
func study5NoFitIDs(points []labeledPoint) []string {
	var ids []string
	for _, p := range points {
		if p.limited && p.rank > 2 {
			ids = append(ids, p.id)
		}
	}
	return ids
}

// study5Candidate reports whether a score is a candidate: under the
// zero-underestimate fit, its exact matches are at least those of score A
// and its ordinal loss is no greater than that of score A.
func study5Candidate(a, s study5Fit) bool {
	return a.feasible && s.feasible && s.exact >= a.exact && s.loss <= a.loss
}

// cmdStudy5 computes the Study 5 scores of every labeled finding, fits the
// word thresholds to the Study 5 panel labels under each score, and prints
// the figures and the verdict that the validation plan defines, then the
// figures of the arms, the replies and the unmarked findings. It reads and
// checks every input before it prints any figure.
func cmdStudy5(args []string) error {
	return reportStudy5(outDir(args), study5CommandFits())
}

// reportStudy5 reads the inputs of the study5 command from dir and prints its
// report, with each fit computed by fit. It returns the error of the first
// input that fails, and then it has printed nothing.
func reportStudy5(dir string, fit study5Fitter) error {
	d, err := loadStudy5Data(dir)
	if err != nil {
		return err
	}
	rows := d.rows
	fmt.Println("=== Study 5: impact if exploited ===")
	fits := reportStudy5Subset("all labeled sets", rows, fit)
	var golden []study5Row
	for _, r := range rows {
		if r.finding.set == setGolden {
			golden = append(golden, r)
		}
	}
	reportStudy5Subset("main labeled set", golden, fit)
	reportStudy5Verdict(fits)
	reportStudy5Differences(rows, fits)
	reportStudy5Arms(d, fits, fit)
	return nil
}

// reportStudy5Subset prints every figure of one subset of the findings and
// returns the zero-underestimate fit of each score. fit computes each fit.
func reportStudy5Subset(title string, rows []study5Row, fit study5Fitter) map[string]study5Fit {
	fmt.Printf("\n--- %s: %d findings ---\n", title, len(rows))
	reportStudy5Agreement(rows)
	ids := make([]string, 0, len(rows))
	label, published := make(map[string]int, len(rows)), make(map[string]int, len(rows))
	for _, r := range rows {
		ids = append(ids, r.finding.ID)
		label[r.finding.ID], published[r.finding.ID] = r.label.rank, r.published
	}
	reportStudy5Shift(ids, label, published, "Study 5 label", "published label", true)
	fmt.Println("Fits to the Study 5 panel labels:")
	return reportStudy5Fits(rows, fit)
}

// reportStudy5Fits prints, for each score, the figures of the fit with no
// underestimate and of the fit with underestimates allowed, and the figures
// of score A at the frozen thresholds. It returns the zero-underestimate fit
// of each score. fit computes each fit.
func reportStudy5Fits(rows []study5Row, fit study5Fitter) map[string]study5Fit {
	fits := make(map[string]study5Fit, len(study5ScoreNames))
	for _, name := range study5ScoreNames {
		points := study5Points(rows, name)
		fits[name] = fit.zeroUnder(points)
		printStudy5Fit(name, "zero underestimates", fits[name], len(points))
		if ids := study5NoFitIDs(points); !fits[name].feasible && len(ids) > 0 {
			fmt.Printf("       labeled debilitating and limited to disruptive: %s\n", strings.Join(ids, ", "))
		}
		printStudy5Fit(name, "underestimates allowed", fit.free(points), len(points))
	}
	points := study5Points(rows, study5ScoreA)
	printStudy5Fit(study5ScoreA, "frozen thresholds", study5At(points, lockedThresholds), len(points))
	return fits
}

// reportStudy5Agreement prints the Fleiss kappa of the panel and the
// findings that have no panel label.
func reportStudy5Agreement(rows []study5Row) {
	counts := make([][4]int, 0, len(rows))
	for _, r := range rows {
		counts = append(counts, r.label.counts)
	}
	k := fleissKappa(counts, study5Raters)
	ids, twoTwo := study5Splits(rows)
	fmt.Printf("Fleiss kappa %.3f (%s)   2-2 splits %d   findings with no panel label %d\n",
		k, kappaLabel(k), twoTwo, len(ids))
	if len(ids) > 0 {
		fmt.Printf("  left out of every fit figure: %s\n", strings.Join(ids, ", "))
	}
}

// reportStudy5Shift prints the table of the labels in rowRanks (rows)
// against the labels in colRanks (columns) over the given ids, and the
// number of findings whose label rose, fell and stayed. rowsLater states
// that the row labels are the later ones, so a finding rose when its row
// label is above its column label. Otherwise the column labels are the
// later ones. A finding with no label on either side is left out, and the
// function returns the number left out.
func reportStudy5Shift(ids []string, rowRanks, colRanks map[string]int, rowCaption, colCaption string, rowsLater bool) int {
	var table [4][4]int
	var rose, fell, stayed, left int
	for _, id := range ids {
		n, rowOK := rowRanks[id]
		p, colOK := colRanks[id]
		if !rowOK || !colOK || n < 0 || p < 0 {
			left++
			continue
		}
		table[n][p]++
		rise := n - p
		if !rowsLater {
			rise = -rise
		}
		switch {
		case rise > 0:
			rose++
		case rise < 0:
			fell++
		default:
			stayed++
		}
	}
	fmt.Printf("%s (rows) against %s (columns):\n", rowCaption, colCaption)
	fmt.Printf("  %-13s", "")
	for _, w := range rankWord {
		fmt.Printf(" %13s", w)
	}
	fmt.Println()
	for n, w := range rankWord {
		fmt.Printf("  %-13s", w)
		for p := range rankWord {
			fmt.Printf(" %13d", table[n][p])
		}
		fmt.Println()
	}
	fmt.Printf("  rose %d   fell %d   stayed %d\n", rose, fell, stayed)
	return left
}

// printStudy5Fit prints the figures of one score under one fit.
func printStudy5Fit(name, kind string, f study5Fit, n int) {
	if !f.feasible {
		fmt.Printf("  %-4s %-22s no thresholds meet the condition\n", name, kind)
		return
	}
	loo := study5NotAvailable
	if !math.IsNaN(f.loo) {
		loo = fmt.Sprintf("%.1f%%", 100*f.loo)
	}
	fmt.Printf("  %-4s %-22s exact %3d/%d  over %3d  under %3d  loss %3d  LOO %6s  {%.4f, %.4f, %.4f}\n",
		name, kind, f.exact, n, f.over, f.under, f.loss, loo, f.t.narrow, f.t.disruptive, f.t.debilitating)
}

// reportStudy5Verdict prints the verdict of each graded score on all the
// findings under the zero-underestimate fit.
func reportStudy5Verdict(fits map[string]study5Fit) {
	a := fits[study5ScoreA]
	fmt.Printf("\nVerdict, all labeled sets, zero-underestimate fit (score A: exact %d, loss %d):\n", a.exact, a.loss)
	for _, name := range study5CandidateNames {
		verdict := study5IsNotCandidate
		if study5Candidate(a, fits[name]) {
			verdict = study5IsCandidate
		}
		fmt.Printf("  %-4s %s\n", name, verdict)
	}
}

// study5MostExact returns the score among B, C, D, C-R and D-R with the most
// exact matches under the zero-underestimate fit. The lower ordinal loss
// decides a tie, and then the order of the plan. It returns "" when none of
// them has a fit.
func study5MostExact(fits map[string]study5Fit) string {
	best := ""
	for _, name := range study5CandidateNames {
		f, b := fits[name], fits[best]
		if !f.feasible {
			continue
		}
		if best == "" || f.exact > b.exact || (f.exact == b.exact && f.loss < b.loss) {
			best = name
		}
	}
	return best
}

// study5Difference is one finding whose predicted level differs between
// score A and the score with the most exact matches. label is its Study 5
// panel label, or study5NoLabel when it has no panel label.
type study5Difference struct {
	id, title         string
	levelA, levelBest int
	label, published  string
}

// study5Differences returns every finding whose predicted level differs
// between score A and the named score, each under its zero-underestimate
// fit. A finding with no Study 5 panel label is included.
func study5Differences(rows []study5Row, fits map[string]study5Fit, best string) []study5Difference {
	a, b := fits[study5ScoreA].t, fits[best].t
	var out []study5Difference
	for _, r := range rows {
		la, lb := a.predict(study5Point(r, study5ScoreA)), b.predict(study5Point(r, best))
		if la == lb {
			continue
		}
		label := study5NoLabel
		if r.label.rank >= 0 {
			label = rankWord[r.label.rank]
		}
		out = append(out, study5Difference{
			id: r.finding.ID, title: r.finding.Title, levelA: la, levelBest: lb,
			label: label, published: rankWord[r.published],
		})
	}
	return out
}

// reportStudy5Differences prints the table of findings whose level differs
// between score A and the score with the most exact matches, with both panel
// labels.
func reportStudy5Differences(rows []study5Row, fits map[string]study5Fit) {
	best := study5MostExact(fits)
	if best == "" {
		fmt.Println("\nNo score among B, C, D, C-R and D-R has a zero-underestimate fit.")
		return
	}
	fmt.Printf("\nFindings whose level differs between score A and score %s:\n", best)
	diffs := study5Differences(rows, fits, best)
	for _, d := range diffs {
		fmt.Printf("  %-5s A %-12s %-3s %-12s Study 5 label %-12s published %-12s %s\n",
			d.id, rankWord[d.levelA], best, rankWord[d.levelBest], d.label, d.published, d.title)
	}
	if len(diffs) == 0 {
		fmt.Println("  " + study5NoLabel)
	}
}
