package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
)

// The impact-only base test fits the three thresholds again on the main
// labeled set, with the CVSS v3.1 Impact sub score in place of the CVSS base
// score, with four exploitability and threat offsets removed, or both. It
// recomputes the adjusted score of each finding from the inputs that its
// vectors file records, in the order the model adds the terms, so that each
// variant changes one part of the score and keeps every other part. The
// panel labels are the published labels of the main labeled set. The fit
// record states the eight rows that impactBaseRows returns.

// The kinds of base of a variant.
const (
	impactBaseCVSS         = iota // the CVSS base score
	impactBaseImpactScaled        // the Impact sub score * 10 / 6.1, not above 10
	impactBaseImpactRaw           // the Impact sub score, not below 0
)

// The terms that a variant adds to its base.
const (
	impactBaseTermsAll  = iota // every offset and declared-fact term of the model
	impactBaseTermsFour        // every term except the four offsets
	impactBaseTermsNone        // no term: the base alone
)

// The four exposure tiers, as the labeled sets name them.
const (
	impactBaseTierPublicUnauthenticated = "Public-Unauthenticated"
	impactBaseTierPublicAuthenticated   = "Public-Authenticated"
	impactBaseTierInternalRoutable      = "Internal-Routable"
	impactBaseTierRestrictedSegmented   = "Restricted-Segmented"
)

// impactBaseTierOffsets are the exposure-tier offsets of the frozen model. A
// positive one is multiplied by base / 10, as a positive classification
// offset is.
var impactBaseTierOffsets = map[string]float64{
	impactBaseTierPublicUnauthenticated: 0.75,
	impactBaseTierPublicAuthenticated:   0.0,
	impactBaseTierInternalRoutable:      -0.75,
	impactBaseTierRestrictedSegmented:   -1.5,
}

// impactBaseSignal is one exploitability or threat offset of the frozen
// model: its offset and its condition over the finding and the base metrics
// of its scored vector.
type impactBaseSignal struct {
	offset float64
	fires  func(f impactBaseFinding, m map[string]string) bool
}

// impactBaseEPSSCutoff is the EPSS percentile at and above which the EPSS
// offset applies.
const impactBaseEPSSCutoff = 0.95

// impactBaseSignals are the exploitability and threat offsets of the frozen
// model, in the order the model adds them: Privileges Required None, High
// and Low, User Interaction None, Privileges Required and User Interaction
// both required, the EPSS offset and the ransomware campaign offset. The
// variants with four offsets removed add none of them. No variant applies
// the KEV minimum rating, which acts after the thresholds.
var impactBaseSignals = []impactBaseSignal{
	{0.5, func(_ impactBaseFinding, m map[string]string) bool { return m["PR"] == "N" }},
	{-0.5, func(_ impactBaseFinding, m map[string]string) bool { return m["PR"] == "H" }},
	{0.0, func(_ impactBaseFinding, m map[string]string) bool { return m["PR"] == "L" }},
	{0.5, func(_ impactBaseFinding, m map[string]string) bool { return m["UI"] == "N" }},
	{-0.5, func(_ impactBaseFinding, m map[string]string) bool { return m["PR"] != "N" && m["UI"] != "N" }},
	{0.5, func(f impactBaseFinding, _ map[string]string) bool {
		return f.EPSSPercentile != nil && *f.EPSSPercentile >= impactBaseEPSSCutoff
	}},
	{0.25, func(f impactBaseFinding, _ map[string]string) bool { return f.Ransomware }},
}

// impactBaseFinding is one finding of the main labeled set as the test reads
// it: the fields that the scores of the fifth study read, and the exposure
// tier, the EPSS percentile and the ransomware campaign flag. The set holds
// no declared misconfiguration, so the public-data-exposure term does not
// apply, and the test that recomputes the adjusted score fails when a term
// is missing.
type impactBaseFinding struct {
	study5Finding
	ExposureTier   string   `json:"exposure_tier"`
	EPSSPercentile *float64 `json:"epss_percentile"`
	Ransomware     bool     `json:"ransomware"`
}

// impactBaseVariant is one row of the test: a base and the terms added to it.
type impactBaseVariant struct {
	name        string
	base, terms int
}

// impactBaseVariants are the eight rows of the test, in the order of the fit
// record. The first row is the adjusted score of the model.
var impactBaseVariants = []impactBaseVariant{
	{"the model", impactBaseCVSS, impactBaseTermsAll},
	{"CVSS base score alone", impactBaseCVSS, impactBaseTermsNone},
	{"Impact sub score alone, multiplied by 10 / 6.1", impactBaseImpactScaled, impactBaseTermsNone},
	{"Impact sub score as the base, multiplied by 10 / 6.1, every offset kept", impactBaseImpactScaled, impactBaseTermsAll},
	{"Impact sub score as the base, every offset kept", impactBaseImpactRaw, impactBaseTermsAll},
	{"Impact sub score as the base, multiplied by 10 / 6.1, four offsets removed", impactBaseImpactScaled, impactBaseTermsFour},
	{"Impact sub score as the base, four offsets removed", impactBaseImpactRaw, impactBaseTermsFour},
	{"CVSS base score as the base, four offsets removed", impactBaseCVSS, impactBaseTermsFour},
}

// readImpactBaseFindings reads the findings of the main labeled set from dir.
func readImpactBaseFindings(dir string) ([]impactBaseFinding, error) {
	path := filepath.Join(dir, setGolden+study5VectorsSuffix)
	b, err := os.ReadFile(path) // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var rows []impactBaseFinding
	if err := json.Unmarshal(b, &rows); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s holds no finding", path)
	}
	return rows, nil
}

// impactBaseScalar returns the raw scalar of one finding under one variant.
// The base comes from the scored vector, as for the scores of the fifth
// study. The terms are added one at a time in the order the model adds them:
// the classification offset, the exposure-tier offset, the exploitability
// and threat offsets, the proximate offsets and the cross-tenant term.
func impactBaseScalar(f impactBaseFinding, v impactBaseVariant) (float64, error) {
	class, ok := study5Classes[f.Classification]
	if !ok {
		return 0, fmt.Errorf("finding %s: unknown classification %q", f.ID, f.Classification)
	}
	tier, ok := impactBaseTierOffsets[f.ExposureTier]
	if !ok {
		return 0, fmt.Errorf("finding %s: unknown exposure tier %q", f.ID, f.ExposureTier)
	}
	metrics, err := study5ParseVector(study5ScoredVector(f.study5Finding))
	if err != nil {
		return 0, fmt.Errorf("finding %s: scored vector: %w", f.ID, err)
	}
	base := f.CVSSBase
	if base <= 0 {
		base = study5BaseScore(metrics)
	}
	impact := math.Max(study5Impact(metrics), 0)
	switch v.base {
	case impactBaseImpactScaled:
		base = math.Min(impact*10/study5ImpactDivisor, 10)
	case impactBaseImpactRaw:
		base = impact
	}
	if v.terms == impactBaseTermsNone {
		return base, nil
	}
	s := base + study5RoleOffset(class.offset, base)
	s += study5RoleOffset(tier, base)
	if v.terms == impactBaseTermsAll {
		for _, sig := range impactBaseSignals {
			if sig.fires(f, metrics) {
				s += sig.offset
			}
		}
	}
	return study5AddCrossTenant(study5AddProximate(s, f.study5Finding), f.study5Finding, class), nil
}

// impactBaseRow holds the figures of one variant: the fit with no
// underestimate, the fit with underestimates permitted, and the findings
// that the first fit overestimates.
type impactBaseRow struct {
	variant         impactBaseVariant
	zeroUnder, free study5Fit
	over            []string
	n               int
}

// impactBaseRows reads the main labeled set and its published panel labels
// from dir and fits each variant with fit.
func impactBaseRows(dir string, fit study5Fitter) ([]impactBaseRow, error) {
	findings, err := readImpactBaseFindings(dir)
	if err != nil {
		return nil, err
	}
	published, err := study5PublishedSet(dir, setGolden)
	if err != nil {
		return nil, err
	}
	rank := make(map[string]int, len(published))
	for _, p := range published {
		rank[p.id] = p.rank
	}
	rows := make([]impactBaseRow, 0, len(impactBaseVariants))
	for _, v := range impactBaseVariants {
		points := make([]labeledPoint, 0, len(findings))
		for _, f := range findings {
			r, ok := rank[f.ID]
			if !ok {
				return nil, fmt.Errorf("finding %s has no published label", f.ID)
			}
			s, err := impactBaseScalar(f, v)
			if err != nil {
				return nil, err
			}
			points = append(points, labeledPoint{id: f.ID, title: f.Title, norm: study5Norm(s), rank: r})
		}
		row := impactBaseRow{variant: v, zeroUnder: fit.zeroUnder(points), free: fit.free(points), n: len(points)}
		for _, p := range points {
			if row.zeroUnder.feasible && row.zeroUnder.t.predict(p) > p.rank {
				row.over = append(row.over, p.id)
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// cmdImpactBase prints the eight rows of the impact-only base test.
func cmdImpactBase(args []string) error {
	rows, err := impactBaseRows(outDir(args), study5CommandFits())
	if err != nil {
		return err
	}
	fmt.Printf("=== Impact-only base test: main labeled set, %d findings ===\n", rows[0].n)
	fmt.Println("The four offsets are the Privileges Required, User Interaction, EPSS and ransomware campaign offsets.")
	for _, r := range rows {
		fmt.Printf("\n%s\n", r.variant.name)
		printStudy5Fit("", "zero underestimates", r.zeroUnder, r.n)
		printStudy5Fit("", "underestimates allowed", r.free, r.n)
		fmt.Printf("  overestimated at zero underestimates: %s\n", strings.Join(r.over, ", "))
	}
	return nil
}
