package main

import (
	"fmt"
	"math"
	"slices"
	"strings"
)

// The changed-model fit fits the three thresholds of the changed model that
// the section Model Change After the FedRAMP Reply of 14 December 2026 of the
// validation plan states. The adjusted score of the changed model is score B
// of the fifth study: the CVSS base score with the classification offset, the
// proximate offsets and the cross-tenant term. The frozen model is score A,
// the adjusted score that the vectors files record, at the frozen thresholds.
// No fit applies a KEV minimum rating. The tallies count the three models on
// every labeled finding, and one tally counts the frozen model with its KEV
// minimum rating, which acted after its thresholds. Version 2.0 of the model
// applies no KEV minimum rating. The fit record states the figures that
// changedModelFit returns.

// changedModelPair holds the figures of the changed model and of the frozen
// model on one set of n findings, each against the published panel labels.
type changedModelPair struct {
	changed, frozen study5Fit
	n               int
}

// changedModelResult holds every figure of the changed-model command. rows
// are the 135 labeled findings with their scores, their panel labels of
// arm 3 and their published panel labels. fits holds score A at the frozen
// thresholds and score B at the thresholds fitted on the main labeled set,
// which the table of differences reads. main is the zero-underestimate fit
// of score B on the main labeled set beside score A at the frozen
// thresholds, whose leave-one-out figure is that of the zero-underestimate
// fit of score A. outside is both models on the labeled findings outside the
// main labeled set, at the same thresholds. arm3 is the zero-underestimate
// fit of score B to the panel labels of arm 3 on the arm3N findings that
// have one. amended holds the figures of the changed model after the
// changes, and breakdown its figures by set and by finding.
type changedModelResult struct {
	rows          []study5Row
	fits          map[string]study5Fit
	main, outside changedModelPair
	arm3          study5Fit
	arm3N         int
	amended       changedModelAmended
	breakdown     changedModelBreakdown
}

// The plan amendment of 15 December 2026 states two changes to the changed
// model, both selected after its first fit. A finding that takes an assumed
// vector, reports the severity high and a network port, is not a declared
// misconfiguration and sits on a classification with a High confidentiality
// requirement takes the critical assumed vector. The public-data-exposure
// term stays, at changedModelPublicDataTerm.

// changedModelPublicDataTerm is the public-data-exposure term of the changed
// model after the changes. The frozen model adds 0.5.
const changedModelPublicDataTerm = 1.0

// The names of the three models in the tallies of the command, as the fit
// record names them.
const (
	changedModelNameFrozen  = "frozen model"
	changedModelNameChanged = "changed model of the first fit"
	changedModelNameAmended = "changed model after the changes"
)

// The names of the four tallies, as the rows of the fit record name them.
const (
	changedModelTallyFrozen    = changedModelNameFrozen + ", without its KEV minimum rating"
	changedModelTallyFrozenKEV = changedModelNameFrozen + ", with its KEV minimum rating"
	changedModelTallyAmended   = changedModelNameAmended + " (version 2.0)"
)

// changedModelFacts are the facts of one labeled finding that the two changes
// read and score B does not.
type changedModelFacts struct {
	ID               string `json:"id"`
	ExposureTier     string `json:"exposure_tier"`
	Port             int    `json:"port"`
	Misconfiguration bool   `json:"misconfiguration"`
	IsKEV            bool   `json:"is_kev"`
}

// changedModelMove is one finding whose score differs between the changed
// model of the first fit and the changed model after the changes.
type changedModelMove struct {
	id            string
	before, after float64 // normalized
}

// changedModelTally counts one model on every labeled finding at its
// thresholds.
type changedModelTally struct {
	name  string
	count changedModelCount
}

// changedModelCount is one count of a tally: the exact matches and the ids
// of the overestimated and the underestimated findings.
type changedModelCount struct {
	exact       int
	over, under []string
}

// changedModelAmended holds the figures of the changed model after the
// changes: its zero-underestimate fit on the main labeled set, the same
// thresholds on the labeled findings outside it, the findings whose score
// the two changes move, the tallies of the three models, the findings whose
// level differs from the frozen model, and the zero-underestimate fit to the
// panel labels of arm 3 on the arm3N findings that have one. points holds each
// labeled finding under the changed model after the changes with its
// published panel label, in the order of the rows it was computed from, and
// facts holds the facts of each finding by id.
type changedModelAmended struct {
	main, outside study5Fit
	moves         []changedModelMove
	tallies       []changedModelTally
	diffs         []study5Difference
	arm3          study5Fit
	arm3N         int
	points        []labeledPoint
	facts         map[string]changedModelFacts
}

// changedModelAmendedScalar returns the raw scalar of one finding in the
// changed model after the changes. The scoring code of the product adds
// the public-data-exposure term before the cross-tenant term and holds the
// sum at the normalizing maximum. This function adds it last, and
// study5Norm holds the normalized score at 1, so the normalized score is the
// same.
func changedModelAmendedScalar(f study5Finding, facts changedModelFacts) (float64, error) {
	class, ok := study5Classes[f.Classification]
	if !ok {
		return 0, fmt.Errorf("finding %s: unknown classification %q", f.ID, f.Classification)
	}
	tier, ok := impactBaseTierOffsets[facts.ExposureTier]
	if !ok {
		return 0, fmt.Errorf("finding %s: unknown exposure tier %q", f.ID, facts.ExposureTier)
	}
	vector := study5ScoredVector(f)
	if changedModelAssumesCritical(f, facts, class) {
		vector = study5AssumedCritical
	}
	metrics, err := study5ParseVector(vector)
	if err != nil {
		return 0, fmt.Errorf("finding %s: scored vector: %w", f.ID, err)
	}
	base := f.CVSSBase
	if base <= 0 {
		base = study5BaseScore(metrics)
	}
	v := study5WithTerms(f, class, base)
	if facts.Misconfiguration && facts.Port == 0 && tier > 0 && class.confHigh {
		v += changedModelPublicDataTerm
	}
	return v, nil
}

// changedModelAssumesCritical reports whether the changed model after the
// changes scores a finding from study5AssumedCritical: it takes an assumed
// vector, reports the severity high and a network port, is not a declared
// misconfiguration, and sits on a classification with a High
// confidentiality requirement.
func changedModelAssumesCritical(f study5Finding, facts changedModelFacts, class study5Class) bool {
	return changedModelTakesAssumed(f) && strings.EqualFold(f.ScannerSeverity, study5SeverityHigh) &&
		facts.Port > 0 && !facts.Misconfiguration && class.confHigh
}

// changedModelTakesAssumed reports whether a finding has no CVSS score and no
// vector that parses, so that it is scored from an assumed vector. The fit
// record calls such a finding a finding with no CVSS score.
func changedModelTakesAssumed(f study5Finding) bool {
	_, err := study5ParseVector(f.Vector)
	return f.CVSSBase <= 0 && err != nil
}

// changedModelCountAt counts points at t. With floor, a finding in the KEV
// catalog is not predicted below debilitating, which is the level of the KEV
// minimum rating of the frozen model for an asset that serves one agency.
func changedModelCountAt(points []labeledPoint, t triple, kev map[string]bool, floor bool) changedModelCount {
	var c changedModelCount
	for _, p := range points {
		pred := t.predict(p)
		if floor && kev[p.id] && pred < len(rankWord)-1 {
			pred = len(rankWord) - 1
		}
		switch {
		case pred == p.rank:
			c.exact++
		case pred > p.rank:
			c.over = append(c.over, p.id)
		default:
			c.under = append(c.under, p.id)
		}
	}
	return c
}

// changedModelAmend computes the figures of the changed model after the
// changes. changed is the first fit of score B on the main labeled set.
func changedModelAmend(dir string, rows []study5Row, changed study5Fit, fit study5Fitter) (changedModelAmended, error) {
	var out changedModelAmended
	facts, err := study5ReadSets(dir, func(f changedModelFacts) string { return f.ID }, func(*changedModelFacts, string) {})
	if err != nil {
		return out, err
	}
	byID := make(map[string]changedModelFacts, len(facts))
	kev := make(map[string]bool, len(facts))
	for _, f := range facts {
		byID[f.ID] = f
		kev[f.ID] = f.IsKEV
	}
	var mainSet, outside, all, arm3 []labeledPoint
	for _, r := range rows {
		x, ok := byID[r.finding.ID]
		if !ok {
			return out, fmt.Errorf("finding %s has no facts in its labeled set", r.finding.ID)
		}
		v, err := changedModelAmendedScalar(r.finding, x)
		if err != nil {
			return out, err
		}
		p := labeledPoint{id: r.finding.ID, title: r.finding.Title, norm: study5Norm(v), rank: r.published}
		if r.label.rank >= 0 {
			q := p
			q.rank = r.label.rank
			arm3 = append(arm3, q)
		}
		if b := study5Norm(r.scores.value(study5ScoreB)); b != p.norm {
			out.moves = append(out.moves, changedModelMove{id: p.id, before: b, after: p.norm})
		}
		all = append(all, p)
		if r.finding.set == setGolden {
			mainSet = append(mainSet, p)
		} else {
			outside = append(outside, p)
		}
	}
	out.points, out.facts = all, byID
	out.main = fit.zeroUnder(mainSet)
	if !out.main.feasible {
		return out, fmt.Errorf("the fit of the changed model after the changes on the main labeled set: no thresholds meet the zero-underestimate condition on %d findings", len(mainSet))
	}
	out.outside = study5At(outside, out.main.t)
	out.arm3, out.arm3N = fit.zeroUnder(arm3), len(arm3)
	if !out.arm3.feasible {
		return out, fmt.Errorf("the fit of the changed model after the changes to the panel labels of arm 3: no thresholds meet the zero-underestimate condition on %d findings", len(arm3))
	}
	for i, r := range rows {
		la, lb := lockedThresholds.predict(study5Point(r, study5ScoreA)), out.main.t.predict(all[i])
		if la == lb {
			continue
		}
		label := study5NoLabel
		if r.label.rank >= 0 {
			label = rankWord[r.label.rank]
		}
		out.diffs = append(out.diffs, study5Difference{
			id: r.finding.ID, title: r.finding.Title, levelA: la, levelBest: lb,
			label: label, published: rankWord[r.published],
		})
	}
	frozen := changedModelPoints(rows, study5ScoreA)
	out.tallies = []changedModelTally{
		{changedModelTallyFrozen, changedModelCountAt(frozen, lockedThresholds, kev, false)},
		{changedModelTallyFrozenKEV, changedModelCountAt(frozen, lockedThresholds, kev, true)},
		{changedModelNameChanged, changedModelCountAt(changedModelPoints(rows, study5ScoreB), changed.t, kev, false)},
		{changedModelTallyAmended, changedModelCountAt(all, out.main.t, kev, false)},
	}
	return out, nil
}

// printChangedModelAmended prints the figures of the changed model after the
// changes.
func printChangedModelAmended(a changedModelAmended, mainN, outsideN int) {
	fmt.Println("\n=== Changed model after the changes ===")
	fmt.Println("A finding takes the assumed vector of the reported severity critical when all of the following hold: the finding has no CVSS score and no CVSS vector, its reported severity is high, it reports a network port, it is not a declared misconfiguration, and the winning classification of the asset carries a High confidentiality requirement.")
	fmt.Printf("The public-data-exposure term is +%.1f.\n", changedModelPublicDataTerm)
	fmt.Printf("\nMain labeled set, published panel labels, %d findings:\n", mainN)
	printStudy5Fit("", "zero underestimates", a.main, mainN)
	fmt.Printf("\nThe %d labeled findings outside the main labeled set, at those thresholds:\n", outsideN)
	printStudy5Fit("", "main set thresholds", a.outside, outsideN)
	fmt.Println("\nFindings whose normalized score the two changes move:")
	for _, m := range a.moves {
		fmt.Printf("  %-5s %.4f -> %.4f\n", m.id, m.before, m.after)
	}
	fmt.Println("\nAll labeled findings, each model at its thresholds:")
	for _, t := range a.tallies {
		fmt.Printf("  %-45s exact %3d  over %3d  under %3d  underestimated: %s\n",
			t.name, t.count.exact, len(t.count.over), len(t.count.under), changedModelIDs(t.count.under))
	}
	for _, t := range a.tallies {
		fmt.Printf("  %s, overestimated: %s\n", t.name, changedModelIDs(t.count.over))
	}
	fmt.Println("\nFindings whose level differs between the frozen model and the changed model after the changes:")
	for _, d := range a.diffs {
		fmt.Printf("  %-5s frozen %-12s after the changes %-12s Study 5 label %-12s published %-12s %s\n",
			d.id, rankWord[d.levelA], rankWord[d.levelBest], d.label, d.published, d.title)
	}
	fmt.Printf("\nThe changed model after the changes fitted to the panel labels of arm 3, %d findings labeled:\n", a.arm3N)
	printStudy5Fit("", "zero underestimates", a.arm3, a.arm3N)
}

// changedModelIDs joins ids for the report, and prints the word none for an
// empty list.
func changedModelIDs(ids []string) string {
	if len(ids) == 0 {
		return study5NoLabel
	}
	return strings.Join(ids, ", ")
}

// changedModelPoints returns the findings of rows under the named score, each
// labeled with its published panel label.
func changedModelPoints(rows []study5Row, name string) []labeledPoint {
	points := make([]labeledPoint, 0, len(rows))
	for _, r := range rows {
		p := study5Point(r, name)
		p.rank = r.published
		points = append(points, p)
	}
	return points
}

// changedModelFit reads the labeled sets, the panel labels of arm 3 and the
// published panel labels from dir and computes every figure of the
// changed-model command, with each zero-underestimate fit computed by the
// zeroUnder function of fit. It fails when an input fails, when a finding has no
// published label, and when a fit has no thresholds that meet the
// zero-underestimate condition.
func changedModelFit(dir string, fit study5Fitter) (*changedModelResult, error) {
	rows, err := loadStudy5(dir)
	if err != nil {
		return nil, err
	}
	var mainSet, outside []study5Row
	for _, r := range rows {
		if r.finding.set == setGolden {
			mainSet = append(mainSet, r)
		} else {
			outside = append(outside, r)
		}
	}
	mainB, mainA := changedModelPoints(mainSet, study5ScoreB), changedModelPoints(mainSet, study5ScoreA)
	changed, refitA := fit.zeroUnder(mainB), fit.zeroUnder(mainA)
	arm3Points := study5Points(rows, study5ScoreB)
	arm3 := fit.zeroUnder(arm3Points)
	for _, c := range []struct {
		what string
		f    study5Fit
		n    int
	}{
		{"score B on the main labeled set", changed, len(mainB)},
		{"score A on the main labeled set", refitA, len(mainA)},
		{"score B to the panel labels of arm 3", arm3, len(arm3Points)},
	} {
		if !c.f.feasible {
			return nil, fmt.Errorf("the fit of %s: no thresholds meet the zero-underestimate condition on %d findings", c.what, c.n)
		}
	}
	frozen := study5At(mainA, lockedThresholds)
	frozen.loo = refitA.loo
	amended, err := changedModelAmend(dir, rows, changed, fit)
	if err != nil {
		return nil, err
	}
	breakdown, err := changedModelBreak(rows, amended)
	if err != nil {
		return nil, err
	}
	return &changedModelResult{
		amended:   amended,
		breakdown: breakdown,
		rows:      rows,
		fits:      map[string]study5Fit{study5ScoreA: frozen, study5ScoreB: changed},
		main:      changedModelPair{changed: changed, frozen: frozen, n: len(mainB)},
		outside: changedModelPair{
			changed: study5At(changedModelPoints(outside, study5ScoreB), changed.t),
			frozen:  study5At(changedModelPoints(outside, study5ScoreA), lockedThresholds),
			n:       len(outside),
		},
		arm3:  arm3,
		arm3N: len(arm3Points),
	}, nil
}

// cmdChangedModel prints the fit of the changed model. It computes every
// figure before it prints any, so a failed input prints nothing.
func cmdChangedModel(args []string) error {
	r, err := changedModelFit(outDir(args), study5CommandFits())
	if err != nil {
		return err
	}
	printChangedModel(r)
	return nil
}

// printChangedModel prints the figures of the changed-model command in the
// order of the validation plan.
func printChangedModel(r *changedModelResult) {
	fmt.Println("=== Changed model: score B of Study 5 against the frozen model, score A ===")
	fmt.Println("No fit applies a KEV minimum rating. One of the last tallies counts the frozen model with its KEV minimum rating, which acted after its thresholds.")
	fmt.Printf("\nMain labeled set, published panel labels, %d findings:\n", r.main.n)
	printStudy5Fit(study5ScoreB, "zero underestimates", r.main.changed, r.main.n)
	printStudy5Fit(study5ScoreA, "frozen thresholds", r.main.frozen, r.main.n)
	fmt.Println("  The leave-one-out figure of score A is that of its zero-underestimate fit.")
	fmt.Printf("\nThe %d labeled findings outside the main labeled set, published panel labels:\n", r.outside.n)
	printStudy5Fit(study5ScoreB, "main set thresholds", r.outside.changed, r.outside.n)
	printStudy5Fit(study5ScoreA, "frozen thresholds", r.outside.frozen, r.outside.n)
	fmt.Println("\nScore A is cut at the frozen thresholds and score B at the thresholds fitted on the main labeled set.")
	fmt.Println("The Study 5 label is the panel label of arm 3.")
	reportStudy5Differences(r.rows, r.fits)
	fmt.Printf("\nScore B fitted to the panel labels of arm 3, %d of the %d findings labeled:\n", r.arm3N, len(r.rows))
	printStudy5Fit(study5ScoreB, "zero underestimates", r.arm3, r.arm3N)
	printChangedModelAmended(r.amended, r.main.n, r.outside.n)
	printChangedModelBreakdown(r.breakdown)
}

// The breakdown holds the figures of the changed model after the changes
// that the fit record states by set and by finding, each at the thresholds
// of its fit on the main labeled set: the fit on each labeled set outside
// the main labeled set, the scores of the cross-tenant reads that the
// labeled sets do not declare, the overestimates of the main labeled set
// beside the findings with the published panel label Minimal that the
// frozen model classifies Narrow, and the findings with no CVSS score.

// changedModelUndeclared are the three cross-tenant reads of the labeled sets
// that do not carry the declared cross-tenant class.
var changedModelUndeclared = []string{"G46", "G82", "G115"}

// changedModelNamed are the findings with no CVSS score whose adjusted scores
// the fit record states.
var changedModelNamed = []string{"G99", "G113", "G102"}

// changedModelOutsideSets are the labeled sets outside the main labeled set.
var changedModelOutsideSets = []string{setExposure, setNonHost, setProbe}

// changedModelSetFit is the changed model after the changes on the n
// labeled findings of one set.
type changedModelSetFit struct {
	set string
	fit study5Fit
	n   int
}

// changedModelScore is one finding in the changed model after the changes:
// its adjusted score, held at the normalizing maximum as the scoring code of
// the product holds it, its normalized score, its severity level and its
// published panel label.
type changedModelScore struct {
	id               string
	adjusted, norm   float64
	level, published int
}

// changedModelCrossTenant is one undeclared cross-tenant read, scored as its
// labeled set records it and with the declared cross-tenant class.
type changedModelCrossTenant struct {
	undeclared, declared changedModelScore
}

// changedModelBreakdown holds the figures of the breakdown. over are the
// findings of the main labeled set that the model overestimates, and
// minimalNarrow are those with the published panel label Minimal that the
// frozen model classifies Narrow. noScoreIDs are the labeled findings that
// take an assumed vector, and noScore counts them against their published
// panel labels.
type changedModelBreakdown struct {
	sets                []changedModelSetFit
	crossTenant         []changedModelCrossTenant
	over, minimalNarrow []string
	noScoreIDs          []string
	noScore             changedModelCount
	named               []changedModelScore
}

// changedModelSelect returns the points of the rows that keep accepts. points
// holds one point per row, in the order of rows. It fails when points and
// rows differ in length, and when a point is not the finding of its row.
func changedModelSelect(rows []study5Row, points []labeledPoint, keep func(study5Row) bool) ([]labeledPoint, error) {
	if len(points) != len(rows) {
		return nil, fmt.Errorf("%d points for %d rows", len(points), len(rows))
	}
	var out []labeledPoint
	for i, r := range rows {
		if points[i].id != r.finding.ID {
			return nil, fmt.Errorf("point %d is finding %s and row %d is finding %s", i, points[i].id, i, r.finding.ID)
		}
		if keep(r) {
			out = append(out, points[i])
		}
	}
	return out, nil
}

// changedModelSetPoints returns the points of the rows of one labeled set. It
// fails as changedModelSelect fails, and when the set selects no finding.
func changedModelSetPoints(rows []study5Row, points []labeledPoint, set string) ([]labeledPoint, error) {
	out, err := changedModelSelect(rows, points, func(r study5Row) bool { return r.finding.set == set })
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("labeled set %s selects no finding", set)
	}
	return out, nil
}

// changedModelScoreOf scores one row in the changed model after the changes
// at t.
func changedModelScoreOf(r study5Row, facts changedModelFacts, t triple) (changedModelScore, error) {
	v, err := changedModelAmendedScalar(r.finding, facts)
	if err != nil {
		return changedModelScore{}, err
	}
	v = math.Min(v, maxImpactScalar)
	norm := study5Norm(v)
	return changedModelScore{
		id: r.finding.ID, adjusted: v, norm: norm,
		level: t.predictRank(norm), published: r.published,
	}, nil
}

// changedModelBreak computes the breakdown from the rows and the figures of
// the changed model after the changes. It fails when the points of that
// model are not one point per row in the order of rows, when a labeled
// set selects no finding, when a named finding is not in the labeled sets,
// and when an undeclared cross-tenant read declares the cross-tenant class.
func changedModelBreak(rows []study5Row, a changedModelAmended) (changedModelBreakdown, error) {
	var out changedModelBreakdown
	t := a.main.t
	for _, set := range changedModelOutsideSets {
		points, err := changedModelSetPoints(rows, a.points, set)
		if err != nil {
			return out, err
		}
		out.sets = append(out.sets, changedModelSetFit{set: set, fit: study5At(points, t), n: len(points)})
	}
	golden, err := changedModelSetPoints(rows, a.points, setGolden)
	if err != nil {
		return out, err
	}
	out.over = changedModelCountAt(golden, t, nil, false).over
	frozen, err := changedModelSetPoints(rows, changedModelPoints(rows, study5ScoreA), setGolden)
	if err != nil {
		return out, err
	}
	for _, p := range frozen {
		if p.rank == wordRank[wordMinimal] && lockedThresholds.predict(p) == wordRank[wordNarrow] {
			out.minimalNarrow = append(out.minimalNarrow, p.id)
		}
	}
	noScore, err := changedModelSelect(rows, a.points, func(r study5Row) bool { return changedModelTakesAssumed(r.finding) })
	if err != nil {
		return out, err
	}
	for _, p := range noScore {
		out.noScoreIDs = append(out.noScoreIDs, p.id)
	}
	out.noScore = changedModelCountAt(noScore, t, nil, false)
	byID := make(map[string]study5Row, len(rows))
	for _, r := range rows {
		byID[r.finding.ID] = r
	}
	if out.crossTenant, err = changedModelCrossTenants(byID, a.facts, t); err != nil {
		return out, err
	}
	for _, id := range changedModelNamed {
		r, ok := byID[id]
		if !ok {
			return out, fmt.Errorf("finding %s is not in the labeled sets", id)
		}
		s, err := changedModelScoreOf(r, a.facts[id], t)
		if err != nil {
			return out, err
		}
		out.named = append(out.named, s)
	}
	return out, nil
}

// changedModelCrossTenants scores each undeclared cross-tenant read as its
// labeled set records it and with the declared cross-tenant class, at t.
func changedModelCrossTenants(byID map[string]study5Row, facts map[string]changedModelFacts, t triple) ([]changedModelCrossTenant, error) {
	var out []changedModelCrossTenant
	for _, id := range changedModelUndeclared {
		r, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("finding %s is not in the labeled sets", id)
		}
		if r.finding.CrossTenantAccess {
			return nil, fmt.Errorf("finding %s declares the cross-tenant class", id)
		}
		undeclared, err := changedModelScoreOf(r, facts[id], t)
		if err != nil {
			return nil, err
		}
		r.finding.CrossTenantAccess = true
		declared, err := changedModelScoreOf(r, facts[id], t)
		if err != nil {
			return nil, err
		}
		out = append(out, changedModelCrossTenant{undeclared: undeclared, declared: declared})
	}
	return out, nil
}

// printChangedModelBreakdown prints the breakdown.
func printChangedModelBreakdown(b changedModelBreakdown) {
	fmt.Println("\n=== Changed model after the changes, by set and by finding ===")
	fmt.Println("Each figure is at the thresholds of the changed model after the changes on the main labeled set.")
	fmt.Println("\nEach labeled set outside the main labeled set, published panel labels:")
	for _, s := range b.sets {
		printStudy5Fit(s.set, "main set thresholds", s.fit, s.n)
	}
	fmt.Println("\nCross-tenant reads that the labeled sets do not declare: adjusted score, normalized score and level, without and with the declared class:")
	for _, c := range b.crossTenant {
		u, d := c.undeclared, c.declared
		fmt.Printf("  %-5s published %-12s without %.4f %.4f %-12s with %.4f %.4f %s\n",
			u.id, rankWord[u.published], u.adjusted, u.norm, rankWord[u.level], d.adjusted, d.norm, rankWord[d.level])
	}
	var both []string
	for _, id := range b.over {
		if slices.Contains(b.minimalNarrow, id) {
			both = append(both, id)
		}
	}
	fmt.Printf("\nOverestimated on the main labeled set, %d findings: %s\n", len(b.over), changedModelIDs(b.over))
	fmt.Printf("Published panel label Minimal and classified Narrow by the frozen model, %d findings: %s\n", len(b.minimalNarrow), changedModelIDs(b.minimalNarrow))
	fmt.Printf("Overestimated and in that group, %d of %d: %s\n", len(both), len(b.over), changedModelIDs(both))
	fmt.Printf("\nThe %d labeled findings with no CVSS score: %s\n", len(b.noScoreIDs), changedModelIDs(b.noScoreIDs))
	fmt.Printf("  at the published panel label %d  above it %d  below it %d\n", b.noScore.exact, len(b.noScore.over), len(b.noScore.under))
	fmt.Printf("  above it: %s\n  below it: %s\n", changedModelIDs(b.noScore.over), changedModelIDs(b.noScore.under))
	for _, s := range b.named {
		fmt.Printf("  %-5s adjusted %.4f  normalized %.4f  level %-12s published %s\n",
			s.id, s.adjusted, s.norm, rankWord[s.level], rankWord[s.published])
	}
}
