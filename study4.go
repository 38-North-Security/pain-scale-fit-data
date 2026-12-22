package main

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
)

// Part A of Study 4 of the validation plan, with its amendment of 21 December
// 2026, runs two analyses on the existing labels. The sensitivity analysis
// varies each offset alone, at zero, at half its size and at twice its size,
// with every other constant frozen, and counts the severity levels against
// the panel labels at the fixed thresholds and after a new zero-underestimate
// fit. The derived-score analysis is in study4_derived.go. Both analyses run
// for the frozen model and for the changed model after the changes, against
// the published panel labels of the 135 findings and against the panel labels
// of arm 3 of Study 5. No computation changes a constant of the model.
//
// The score of a finding is held as its terms, in the order the model adds
// them, and a variation replaces one term. The terms come from the functions
// that score the findings in the other commands, and positive control 1
// holds their sum equal to the recorded adjusted score of the frozen model
// and to the score of the changed model after the changes.

// The two models of Part A, as indexes.
const (
	study4Frozen = iota
	study4Changed
)

// study4ModelNames names the models, in the order of their indexes.
var study4ModelNames = []string{changedModelNameFrozen, changedModelNameAmended}

// study4Thresholds are the fixed thresholds of each model.
var study4Thresholds = [2]triple{lockedThresholds, changedModelThresholds}

// The two sets of labels of Part A, as indexes.
const (
	study4Published = iota
	study4Arm3
)

// study4LabelNames names the sets of labels, in the order of their indexes.
var study4LabelNames = []string{"published panel labels", "panel labels of arm 3 of Study 5"}

// study4RecordedCounts are the exact matches, overestimates and
// underestimates of each model at its thresholds on the 135 findings against
// the published panel labels, with no KEV minimum rating, as the first and the
// last rows of Table 30 of the fit record state them. Positive control 2
// compares the recomputed
// counts with them.
var study4RecordedCounts = [2][3]int{{113, 22, 0}, {115, 19, 1}}

const (
	// study4FrozenPublicDataTerm is the public-data-exposure term of the
	// frozen model. The model adds it before the cross-tenant term.
	study4FrozenPublicDataTerm = 0.5
	// study4MinApplies is the number of labeled findings below which an
	// offset is reported as not tested by the labels.
	study4MinApplies = 5
	// study4Tolerance is the largest difference between a recomputed score
	// and a recorded score that positive control 1 accepts.
	study4Tolerance = 1e-9
)

// The terms of a score, as indexes into its terms. The frozen model adds the
// base, the classification offset, the exposure-tier offset, the seven
// exploitability and threat offsets of impactBaseSignals and the proximate
// offsets. The changed model after the changes adds the base, the
// classification offset and the proximate offsets.
const (
	study4TermBase   = 0
	study4TermClass  = 1
	study4TermTier   = 2
	study4TermSignal = 3
)

// study4SignalNames names the offsets of impactBaseSignals, in its order. The
// first study4PRUI of them are the Privileges Required and User Interaction
// offsets.
var study4SignalNames = []string{
	"Privileges Required None", "Privileges Required High", "Privileges Required Low", "User Interaction None",
	"Privileges Required and User Interaction both required", "EPSS percentile at or above 0.95", "ransomware campaign",
}

// study4PRUI is the number of Privileges Required and User Interaction
// offsets at the head of impactBaseSignals.
const study4PRUI = 5

// study4ClassOrder is the order in which the report gives the seven
// classifications.
var study4ClassOrder = []string{
	study5ClassBoundary, study5ClassIdentity, study5ClassMultiTenant, study5ClassSingleTenant,
	study5ClassFedProc, study5ClassNonFedProc, study5ClassAncillary,
}

// study4TierOrder is the order in which the report gives the four exposure
// tiers.
var study4TierOrder = []string{
	impactBaseTierPublicUnauthenticated, impactBaseTierPublicAuthenticated,
	impactBaseTierInternalRoutable, impactBaseTierRestrictedSegmented,
}

// study4Variations are the three variations of an offset, as multiples of its
// size.
var study4Variations = []struct {
	name   string
	factor float64
}{{"zero", 0}, {"half", 0.5}, {"twice", 2}}

// study4Finding is one labeled finding with every input of Part A. labels
// holds its published panel label and its panel label of arm 3, or
// residualNoLabel for none. terms holds the terms of each model and
// publicData its public-data-exposure term. signals and proximate record
// which offsets of impactBaseSignals and study5ProximateSignals apply.
// vector holds the base metrics of the vector of the finding, nil when it has
// no CVSS v3.0 or v3.1 vector, and env its environmental score under each
// model. changed is the score of the changed model after the changes that
// changedModelAmendedScalar returns.
type study4Finding struct {
	f                  study5Finding
	class              study5Class
	tier               string
	labels             [2]int
	terms              [2][]float64
	publicData         [2]float64
	signals, proximate []bool
	vector             map[string]string
	env                [2]float64
	changed            float64
}

// scalar returns the raw scalar of the finding under model with the given
// terms. The frozen model adds the public-data-exposure term before the
// cross-tenant term. The changed model after the changes adds it last, as
// changedModelAmendedScalar does.
func (x *study4Finding) scalar(model int, terms []float64) float64 {
	v := 0.0
	for _, t := range terms {
		v += t
	}
	if model == study4Frozen {
		return study5AddCrossTenant(v+x.publicData[model], x.f, x.class)
	}
	return study5AddCrossTenant(v, x.f, x.class) + x.publicData[model]
}

// derivedTerms returns the terms of form 2 of the derived score under model:
// the environmental score in place of the base, and no classification
// offset. For the frozen model it also removes the exposure-tier offset and
// the Privileges Required and User Interaction offsets. The other terms keep
// their values in the model.
func (x *study4Finding) derivedTerms(model int) []float64 {
	terms := slices.Clone(x.terms[model])
	terms[study4TermBase], terms[study4TermClass] = x.env[model], 0
	if model == study4Frozen {
		terms[study4TermTier] = 0
		for k := 0; k < study4PRUI; k++ {
			terms[study4TermSignal+k] = 0
		}
	}
	return terms
}

// study4Offset is one offset of the sensitivity analysis: its name, its size
// in the model, the index of the term it sets, whether a positive value is
// multiplied by the base divided by 10, and the findings it applies to.
type study4Offset struct {
	name    string
	size    float64
	term    int
	scaled  bool
	applies func(x *study4Finding) bool
}

// valueAt returns the term that the offset adds to x under model at value.
func (o study4Offset) valueAt(x *study4Finding, model int, value float64) float64 {
	if o.scaled {
		return study5RoleOffset(value, x.terms[model][study4TermBase])
	}
	return value
}

// study4Offsets returns the offsets that the sensitivity analysis varies for
// model, in the order of the report. It fails when a proximate offset at
// twice its size passes its cap, because the terms hold each proximate offset
// without its cap.
func study4Offsets(model int) ([]study4Offset, error) {
	var out []study4Offset
	for _, name := range study4ClassOrder {
		out = append(out, study4Offset{name: "classification " + name, size: study5Classes[name].offset, term: study4TermClass, scaled: true,
			applies: func(x *study4Finding) bool { return x.f.Classification == name }})
	}
	proximateAt := study4TermClass + 1
	if model == study4Frozen {
		for _, name := range study4TierOrder {
			out = append(out, study4Offset{name: "exposure tier " + name, size: impactBaseTierOffsets[name], term: study4TermTier, scaled: true,
				applies: func(x *study4Finding) bool { return x.tier == name }})
		}
		if len(study4SignalNames) != len(impactBaseSignals) {
			return nil, fmt.Errorf("%d names for %d exploitability and threat offsets", len(study4SignalNames), len(impactBaseSignals))
		}
		for k, s := range impactBaseSignals {
			out = append(out, study4Offset{name: study4SignalNames[k], size: s.offset, term: study4TermSignal + k,
				applies: func(x *study4Finding) bool { return x.signals[k] }})
		}
		proximateAt = study4TermSignal + len(impactBaseSignals)
	}
	for k, p := range study5ProximateSignals {
		if p.capOffset >= 0 && 2*p.offset > p.capOffset {
			return nil, fmt.Errorf("the proximate offset %s at twice its size passes its cap", p.name)
		}
		out = append(out, study4Offset{name: "proximate " + p.name, size: p.offset, term: proximateAt + k,
			applies: func(x *study4Finding) bool { return x.proximate[k] }})
	}
	return out, nil
}

// study4Load reads the labeled sets, their facts, the published panel labels
// and the panel labels of arm 3 from dir, and returns every finding with its
// terms under both models.
func study4Load(dir string) ([]study4Finding, error) {
	rows, err := loadStudy5(dir)
	if err != nil {
		return nil, err
	}
	frozen, err := study5ReadSets(dir, func(f impactBaseFinding) string { return f.ID }, func(*impactBaseFinding, string) {})
	if err != nil {
		return nil, err
	}
	facts, err := study5ReadSets(dir, func(f changedModelFacts) string { return f.ID }, func(*changedModelFacts, string) {})
	if err != nil {
		return nil, err
	}
	frozenByID := make(map[string]impactBaseFinding, len(frozen))
	for _, f := range frozen {
		frozenByID[f.ID] = f
	}
	factsByID := make(map[string]changedModelFacts, len(facts))
	for _, f := range facts {
		factsByID[f.ID] = f
	}
	out := make([]study4Finding, 0, len(rows))
	for _, r := range rows {
		x, err := study4FindingOf(r, frozenByID[r.finding.ID], factsByID[r.finding.ID])
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, nil
}

// study4FindingOf computes the terms of one finding under both models and
// its environmental scores. ib is the finding as the frozen model reads it
// and facts are the facts that the changed model after the changes reads.
func study4FindingOf(r study5Row, ib impactBaseFinding, facts changedModelFacts) (study4Finding, error) {
	f := r.finding
	class, okClass := study5Classes[f.Classification]
	req, okReq := study4Table1[f.Classification]
	tierOffset, okTier := impactBaseTierOffsets[ib.ExposureTier]
	if !okClass || !okReq || !okTier || ib.ID != f.ID || facts.ID != f.ID {
		return study4Finding{}, fmt.Errorf("finding %s: no classification, exposure tier or facts that Part A reads", f.ID)
	}
	metrics, err := study5ParseVector(study5ScoredVector(f))
	if err != nil {
		return study4Finding{}, fmt.Errorf("finding %s: scored vector: %w", f.ID, err)
	}
	base, err := impactBaseScalar(ib, impactBaseVariant{base: impactBaseCVSS, terms: impactBaseTermsNone})
	if err != nil {
		return study4Finding{}, err
	}
	x := study4Finding{f: f, class: class, tier: ib.ExposureTier, labels: [2]int{r.published, r.label.rank}}
	frozen := []float64{base, study5RoleOffset(class.offset, base), study5RoleOffset(tierOffset, base)}
	for _, s := range impactBaseSignals {
		x.signals = append(x.signals, s.fires(ib, metrics))
		frozen = append(frozen, study4Fired(x.signals[len(x.signals)-1], s.offset))
	}
	if x.changed, err = changedModelAmendedScalar(f, facts); err != nil {
		return study4Finding{}, err
	}
	split, err := residualTermsOf(f, facts, x.changed)
	if err != nil {
		return study4Finding{}, err
	}
	changed := []float64{split.base, split.class}
	for _, p := range study5ProximateSignals {
		x.proximate = append(x.proximate, p.fires(f))
		frozen = append(frozen, study4Fired(p.fires(f), p.offset))
		changed = append(changed, study4Fired(p.fires(f), p.offset))
	}
	x.terms = [2][]float64{frozen, changed}
	x.publicData[study4Changed] = split.publicData
	if split.publicData != 0 {
		x.publicData[study4Frozen] = study4FrozenPublicDataTerm
	}
	if own, err := study5ParseVector(f.Vector); err == nil {
		mod, err := study4Modified(ib.ExposureTier, own)
		if err != nil {
			return study4Finding{}, fmt.Errorf("finding %s: %w", f.ID, err)
		}
		x.vector = own
		x.env = [2]float64{study4Environmental(own, req, mod), study4Environmental(own, req, nil)}
	}
	return x, nil
}

// study4Fired returns offset when the offset applies, else 0.
func study4Fired(applies bool, offset float64) float64 {
	if applies {
		return offset
	}
	return 0
}

// study4Controls computes the three positive controls on findings and returns
// the line that states each. It fails when a control fails, and the error
// names each finding that fails it.
func study4Controls(findings []study4Finding) ([]string, error) {
	var bad []string
	worst := 0.0
	for i := range findings {
		x := &findings[i]
		dFrozen := math.Abs(x.scalar(study4Frozen, x.terms[study4Frozen]) - x.f.Adjusted)
		dChanged := math.Abs(x.scalar(study4Changed, x.terms[study4Changed]) - x.changed)
		worst = max(worst, dFrozen, dChanged)
		if dFrozen > study4Tolerance || dChanged > study4Tolerance {
			bad = append(bad, fmt.Sprintf("%s (frozen model %.6g, changed model after the changes %.6g)", x.f.ID, dFrozen, dChanged))
		}
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("positive control 1: the recomputed score differs from the recorded score of %s", strings.Join(bad, ", "))
	}
	lines := []string{fmt.Sprintf("Positive control 1: on each of the %d findings the recomputed adjusted score of the frozen model equals "+
		"the recorded adjusted score, and the recomputed score of the changed model after the changes equals its score in the "+
		"changed-model command, to %.0e. The largest difference is %.1e.", len(findings), study4Tolerance, worst)}
	var counts []string
	for model := range study4ModelNames {
		var points []labeledPoint
		for i := range findings {
			x := &findings[i]
			points = append(points, labeledPoint{id: x.f.ID, norm: study5Norm(x.scalar(model, x.terms[model])), rank: x.labels[study4Published]})
		}
		fit := study5At(points, study4Thresholds[model])
		if got := [3]int{fit.exact, fit.over, fit.under}; got != study4RecordedCounts[model] {
			return nil, fmt.Errorf("positive control 2: the %s gives exact, over and under %v on the published panel labels, the fit record states %v",
				study4ModelNames[model], got, study4RecordedCounts[model])
		}
		counts = append(counts, fmt.Sprintf("the %s at %s gives %d exact matches, %d overestimates and %d underestimates",
			study4ModelNames[model], residualTriple(study4Thresholds[model]), fit.exact, fit.over, fit.under))
	}
	lines = append(lines, fmt.Sprintf("Positive control 2: with no variation, on the %d findings against the published panel labels, %s, "+
		"as the rows of Table 30 of the fit record without a KEV minimum rating state.", len(findings), strings.Join(counts, ", and ")))
	line, err := study4Control3(findings)
	if err != nil {
		return nil, err
	}
	return append(lines, line), nil
}

// study4Control3 holds the environmental score with every requirement at
// Medium and no modified metric equal to the base score of the vector, for
// each finding with a vector.
func study4Control3(findings []study4Finding) (string, error) {
	n := 0
	var bad []string
	for i := range findings {
		x := &findings[i]
		if x.vector == nil {
			continue
		}
		n++
		env, base := study4Environmental(x.vector, study4MediumRequirements, nil), study5BaseScore(x.vector)
		if math.Abs(env-base) > study4Tolerance {
			bad = append(bad, fmt.Sprintf("%s (environmental %.1f, base %.1f)", x.f.ID, env, base))
		}
	}
	if n == 0 || len(bad) > 0 {
		return "", fmt.Errorf("positive control 3: %d findings with a vector, the environmental score differs from the base score of %s", n, changedModelIDs(bad))
	}
	return fmt.Sprintf("Positive control 3: with every requirement at Medium and no modified metric, the environmental score equals "+
		"the CVSS v3.1 base score of the vector for each of the %d findings that have one.", n), nil
}

// study4Variation is one variation of one offset, or no variation: its name,
// the value of the offset, the number of findings whose severity level at the
// fixed thresholds moves up and down, the figures at the fixed thresholds,
// and the zero-underestimate fit.
type study4Variation struct {
	name         string
	value        float64
	up, down     int
	fixed, refit study5Fit
}

// study4OffsetResult is the sensitivity of the severity level to one offset:
// the number of labeled findings it applies to, its variations, and the
// reason it is not tested by the labels, or empty when it is.
type study4OffsetResult struct {
	offset     study4Offset
	applies    int
	variations []study4Variation
	notTested  string
}

// study4Sensitivity is the sensitivity analysis of one model against one set
// of labels on its n findings. base is the model with no variation.
type study4Sensitivity struct {
	model, labels, n int
	base             study4Variation
	offsets          []study4OffsetResult
}

// study4SensitivityAnalysis varies each offset of offsets alone under model
// on the findings with a label in the set labels. Each variation is counted
// at the fixed thresholds of the model and fitted again with no
// underestimate permitted.
func study4SensitivityAnalysis(findings []study4Finding, model, labels int, offsets []study4Offset) study4Sensitivity {
	var kept []study4Finding
	for _, x := range findings {
		if x.labels[labels] != residualNoLabel {
			kept = append(kept, x)
		}
	}
	fixed := study4Thresholds[model]
	basePoints := study4Varied(kept, model, labels, study4Offset{applies: func(*study4Finding) bool { return false }}, 0)
	s := study4Sensitivity{model: model, labels: labels, n: len(kept),
		base: study4Variation{name: study5NoLabel, fixed: study5At(basePoints, fixed), refit: residualZeroUnder(basePoints)}}
	var jobs []*study4Variation
	var jobPoints [][]labeledPoint
	s.offsets = make([]study4OffsetResult, len(offsets))
	for i, o := range offsets {
		r := &s.offsets[i]
		r.offset = o
		for j := range kept {
			if o.applies(&kept[j]) {
				r.applies++
			}
		}
		if o.size == 0 {
			r.notTested = "the size of the offset is 0"
			continue
		}
		r.variations = make([]study4Variation, len(study4Variations))
		for v, vr := range study4Variations {
			// Adding 0 turns the zero of a negative offset into +0, so the
			// report does not print -0.000.
			value := o.size*vr.factor + 0
			points := study4Varied(kept, model, labels, o, value)
			va := &r.variations[v]
			*va = study4Variation{name: vr.name, value: value, fixed: study5At(points, fixed)}
			for j, p := range points {
				switch before, after := fixed.predict(basePoints[j]), fixed.predict(p); {
				case after > before:
					va.up++
				case after < before:
					va.down++
				}
			}
			jobs, jobPoints = append(jobs, va), append(jobPoints, points)
		}
		r.notTested = study4NotTested(r)
	}
	residualEach(len(jobs), func(k int) { jobs[k].refit = residualZeroUnder(jobPoints[k]) })
	return s
}

// study4Varied returns the findings under model with offset o at value, each
// labeled with its label in the set labels.
func study4Varied(findings []study4Finding, model, labels int, o study4Offset, value float64) []labeledPoint {
	points := make([]labeledPoint, len(findings))
	for j := range findings {
		x := &findings[j]
		terms := x.terms[model]
		if o.applies(x) {
			terms = slices.Clone(terms)
			terms[o.term] = o.valueAt(x, model, value)
		}
		points[j] = labeledPoint{id: x.f.ID, title: x.f.Title, norm: study5Norm(x.scalar(model, terms)), rank: x.labels[labels]}
	}
	return points
}

// study4NotTested returns the reason that the labels do not test an offset
// with variations, or empty when they do.
func study4NotTested(r *study4OffsetResult) string {
	if r.applies < study4MinApplies {
		return "it applies to fewer than five labeled findings"
	}
	for _, v := range r.variations {
		if v.up+v.down > 0 {
			return ""
		}
	}
	return "no variation changes a severity level"
}

// study4Result holds every figure of Part A.
type study4Result struct {
	findings    []study4Finding
	controls    []string
	sensitivity []study4Sensitivity
	derived     []study4Derived
	noVector    []string
}

// study4PartA reads the inputs from dir, computes the positive controls, and
// computes both analyses for each model against each set of labels. With loo
// false, the fits of the derived-score analysis carry no leave-one-out
// figure. It fails when an input fails or a positive control fails, and then
// it computes no analysis.
func study4PartA(dir string, loo bool) (*study4Result, error) {
	findings, err := study4Load(dir)
	if err != nil {
		return nil, err
	}
	controls, err := study4Controls(findings)
	if err != nil {
		return nil, err
	}
	fit := residualZeroUnder
	if loo {
		fit = study5FitZeroUnder
	}
	res := &study4Result{findings: findings, controls: controls, noVector: study4NoVector(findings)}
	for model := range study4ModelNames {
		offsets, err := study4Offsets(model)
		if err != nil {
			return nil, err
		}
		for labels := range study4LabelNames {
			res.sensitivity = append(res.sensitivity, study4SensitivityAnalysis(findings, model, labels, offsets))
			res.derived = append(res.derived, study4DerivedAnalysis(findings, model, labels, fit))
		}
	}
	return res, nil
}

// cmdStudy4A prints Part A of Study 4. It computes every figure before it
// prints any, so a failed input or a failed positive control prints nothing.
func cmdStudy4A(args []string) error {
	if len(args) != 0 && (len(args) != 2 || args[0] != flagOut) {
		return errors.New("study4-a takes only -out DIR")
	}
	res, err := study4PartA(outDir(args), true)
	if err != nil {
		return err
	}
	forms, err := study4Forms(res.findings, true)
	if err != nil {
		return err
	}
	fmt.Println("# Part A of Study 4: Sensitivity and a Derived Score on the Existing Labels")
	fmt.Println()
	for _, line := range res.controls {
		fmt.Println(line)
	}
	printStudy4Sensitivity(res)
	printStudy4Derived(res)
	printStudy4Forms(forms)
	return nil
}

// printStudy4Sensitivity prints the sensitivity analysis of each model
// against each set of labels.
func printStudy4Sensitivity(res *study4Result) {
	fmt.Print("\n## Analysis 1. Sensitivity of the Severity Level to Each Offset\n\n")
	fmt.Println("Each offset is varied alone, with every other constant frozen: at zero, at half its size and at twice its size. " +
		"Up and down count the findings whose severity level at the fixed thresholds moves from its level under the model. " +
		"The fit is the zero-underestimate fit of the thresholds under the variation. The normalizing maximum stays 21.0.")
	for _, s := range res.sensitivity {
		fmt.Printf("\n### %s, %s\n\n%d findings. Fixed thresholds %s.\n\n", study4Title(study4ModelNames[s.model]), study4LabelNames[s.labels],
			s.n, residualTriple(study4Thresholds[s.model]))
		residualHeader(study4SensitivityColumns...)
		residualRow(study4VariationCells("none (the model)", "", "", s.base, "")...)
		for _, r := range s.offsets {
			for _, cells := range study4OffsetRows(r) {
				residualRow(cells...)
			}
		}
	}
}

// study4SensitivityColumns are the columns of a table of the sensitivity
// analysis.
var study4SensitivityColumns = []string{
	"Offset", "Size", "Findings it applies to", "Variation", "Value", "Up", "Down", residualColExact, "Overestimates",
	"Underestimates", "Exact after the fit", "Overestimates after the fit", "Underestimates after the fit",
	"Thresholds of the fit", "Tested by the labels",
}

// study4OffsetRows returns the rows of one offset: one row for each
// variation, or one row that states why it has none.
func study4OffsetRows(r study4OffsetResult) [][]string {
	tested := "yes"
	if r.notTested != "" {
		tested = "no: " + r.notTested
	}
	size, applies := fmt.Sprintf("%+.2f", r.offset.size), fmt.Sprint(r.applies)
	if len(r.variations) == 0 {
		cells := []string{r.offset.name, size, applies}
		for range study4SensitivityColumns[3 : len(study4SensitivityColumns)-1] {
			cells = append(cells, study5NotAvailable)
		}
		return [][]string{append(cells, tested)}
	}
	var rows [][]string
	for _, v := range r.variations {
		rows = append(rows, study4VariationCells(r.offset.name, size, applies, v, tested))
	}
	return rows
}

// study4VariationCells returns the cells of one row of the sensitivity
// analysis.
func study4VariationCells(name, size, applies string, v study4Variation, tested string) []string {
	value := ""
	if size != "" {
		value = fmt.Sprintf("%+.3f", v.value)
	}
	return []string{name, size, applies, v.name, value, fmt.Sprint(v.up), fmt.Sprint(v.down),
		fmt.Sprint(v.fixed.exact), fmt.Sprint(v.fixed.over), fmt.Sprint(v.fixed.under),
		fmt.Sprint(v.refit.exact), fmt.Sprint(v.refit.over), fmt.Sprint(v.refit.under), residualTriple(v.refit.t), tested}
}
