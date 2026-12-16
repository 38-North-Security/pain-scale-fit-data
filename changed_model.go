package main

import (
	"fmt"
	"strings"
)

// The changed-model fit fits the three thresholds of the changed model that
// the section Model Change After the FedRAMP Reply of 14 December 2026 of the
// validation plan states. The adjusted score of the changed model is score B
// of the fifth study: the CVSS base score with the classification offset, the
// proximate offsets and the cross-tenant term. The frozen model is score A,
// the adjusted score that the vectors files record, at the frozen thresholds.
// No fit applies the KEV minimum rating, which acts after the thresholds. The
// tallies of the three models count the findings before that rating and
// after it. The fit record states the figures that changedModelFit returns.

// changedModelPair holds the figures of the changed model and of the frozen
// model on one set of n findings, each against the published panel labels.
type changedModelPair struct {
	changed, frozen study5Fit
	n               int
}

// changedModelResult holds every figure of the changed-model command. rows
// are the 135 labeled findings with their scores, their arm 3 panel labels
// and their published panel labels. fits holds score A at the frozen
// thresholds and score B at the thresholds fitted on the main labeled set,
// which the table of differences reads. main is the zero-underestimate fit
// of score B on the main labeled set beside score A at the frozen
// thresholds, whose leave-one-out figure is that of the zero-underestimate
// fit of score A. outside is both models on the labeled findings outside the
// main labeled set, at the same thresholds. arm3 is the zero-underestimate
// fit of score B to the arm 3 panel labels on the arm3N findings that have
// one. amended holds the figures of the changed model after the amendment of
// 15 December 2026.
type changedModelResult struct {
	rows          []study5Row
	fits          map[string]study5Fit
	main, outside changedModelPair
	arm3          study5Fit
	arm3N         int
	amended       changedModelAmended
}

// The amendment of 15 December 2026 to the validation plan changes the
// changed model in two places after its first fit. A finding that takes an
// assumed vector, reports the severity high and a network port, is not a
// declared misconfiguration and sits on a classification with a High
// confidentiality requirement takes the critical assumed vector. The
// public-data-exposure term stays, at changedModelPublicDataTerm.

// changedModelPublicDataTerm is the public-data-exposure term of the changed
// model after the amendment. The frozen model adds 0.5.
const changedModelPublicDataTerm = 1.0

// The names of the three models in the tallies of the command.
const (
	changedModelNameFrozen  = "frozen model"
	changedModelNameChanged = "changed model"
	changedModelNameAmended = "after the amendment"
)

// changedModelFacts are the facts of one labeled finding that the amendment
// reads and score B does not.
type changedModelFacts struct {
	ID               string `json:"id"`
	ExposureTier     string `json:"exposure_tier"`
	Port             int    `json:"port"`
	Misconfiguration bool   `json:"misconfiguration"`
	IsKEV            bool   `json:"is_kev"`
}

// changedModelMove is one finding whose score differs between the changed
// model and the changed model after the amendment.
type changedModelMove struct {
	id            string
	before, after float64 // normalized
}

// changedModelTally counts one model on every labeled finding at its
// thresholds, before the KEV minimum rating and after it.
type changedModelTally struct {
	name          string
	before, after changedModelCount
}

// changedModelCount is one count of a tally: the exact matches and the ids
// of the overestimated and the underestimated findings.
type changedModelCount struct {
	exact       int
	over, under []string
}

// changedModelAmended holds the figures of the changed model after the
// amendment: its zero-underestimate fit on the main labeled set, the same
// thresholds on the labeled findings outside it, the findings whose score
// the amendment moves, the tallies of the three models, the findings whose
// level differs from the frozen model, and the zero-underestimate fit to the
// arm 3 panel labels on the arm3N findings that have one.
type changedModelAmended struct {
	main, outside study5Fit
	moves         []changedModelMove
	tallies       []changedModelTally
	diffs         []study5Difference
	arm3          study5Fit
	arm3N         int
}

// changedModelAmendedScalar returns the raw scalar of one finding in the
// changed model after the amendment. The scoring code of the product adds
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
	_, parseErr := study5ParseVector(f.Vector)
	assumed := f.CVSSBase <= 0 && parseErr != nil
	if assumed && strings.EqualFold(f.ScannerSeverity, study5SeverityHigh) &&
		facts.Port > 0 && !facts.Misconfiguration && class.confHigh {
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

// changedModelCountAt counts points at t. With floor, a finding in the KEV
// catalog is not predicted below debilitating, which is the level of the KEV
// minimum rating for an asset that serves one agency.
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
// amendment. changed is the fit of score B on the main labeled set.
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
	out.main = fit.zeroUnder(mainSet)
	if !out.main.feasible {
		return out, fmt.Errorf("the fit of the changed model after the amendment on the main labeled set: no thresholds meet the zero-underestimate condition on %d findings", len(mainSet))
	}
	out.outside = study5At(outside, out.main.t)
	out.arm3, out.arm3N = fit.zeroUnder(arm3), len(arm3)
	if !out.arm3.feasible {
		return out, fmt.Errorf("the fit of the changed model after the amendment to the arm 3 panel labels: no thresholds meet the zero-underestimate condition on %d findings", len(arm3))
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
	for _, m := range []struct {
		name   string
		points []labeledPoint
		t      triple
	}{
		{changedModelNameFrozen, changedModelPoints(rows, study5ScoreA), lockedThresholds},
		{changedModelNameChanged, changedModelPoints(rows, study5ScoreB), changed.t},
		{changedModelNameAmended, all, out.main.t},
	} {
		out.tallies = append(out.tallies, changedModelTally{
			name:   m.name,
			before: changedModelCountAt(m.points, m.t, kev, false),
			after:  changedModelCountAt(m.points, m.t, kev, true),
		})
	}
	return out, nil
}

// printChangedModelAmended prints the figures of the changed model after the
// amendment.
func printChangedModelAmended(a changedModelAmended, mainN, outsideN int) {
	fmt.Println("\n=== Changed model after the amendment of 15 December 2026 ===")
	fmt.Printf("A high port finding with no CVSS score on a High confidentiality asset takes the critical assumed vector, and the public-data-exposure term is +%.1f.\n", changedModelPublicDataTerm)
	fmt.Printf("\nMain labeled set, published panel labels, %d findings:\n", mainN)
	printStudy5Fit("", "zero underestimates", a.main, mainN)
	fmt.Printf("\nThe %d labeled findings outside the main labeled set, at those thresholds:\n", outsideN)
	printStudy5Fit("", "main set thresholds", a.outside, outsideN)
	fmt.Println("\nFindings whose normalized score the amendment changes:")
	for _, m := range a.moves {
		fmt.Printf("  %-5s %.4f -> %.4f\n", m.id, m.before, m.after)
	}
	fmt.Println("\nAll labeled findings, each model at its thresholds, before and after the KEV minimum rating:")
	for _, t := range a.tallies {
		for _, c := range []struct {
			when string
			n    changedModelCount
		}{{"before", t.before}, {"after", t.after}} {
			fmt.Printf("  %-20s %-6s exact %3d  over %3d  under %3d  underestimated: %s\n",
				t.name, c.when, c.n.exact, len(c.n.over), len(c.n.under), changedModelIDs(c.n.under))
		}
	}
	for _, t := range a.tallies {
		fmt.Printf("  %s, overestimated before the KEV minimum rating: %s\n", t.name, changedModelIDs(t.before.over))
	}
	fmt.Println("\nFindings whose level differs between the frozen model and the changed model after the amendment:")
	for _, d := range a.diffs {
		fmt.Printf("  %-5s frozen %-12s amended %-12s Study 5 label %-12s published %-12s %s\n",
			d.id, rankWord[d.levelA], rankWord[d.levelBest], d.label, d.published, d.title)
	}
	fmt.Printf("\nThe changed model after the amendment fitted to the arm 3 panel labels, %d findings labeled:\n", a.arm3N)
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

// changedModelFit reads the labeled sets, the arm 3 panel labels and the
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
		{"score B to the arm 3 panel labels", arm3, len(arm3Points)},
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
	return &changedModelResult{
		amended: amended,
		rows:    rows,
		fits:    map[string]study5Fit{study5ScoreA: frozen, study5ScoreB: changed},
		main:    changedModelPair{changed: changed, frozen: frozen, n: len(mainB)},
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
	fmt.Println("No fit applies the KEV minimum rating, which acts after the thresholds. The last tallies count the findings before it and after it.")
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
	fmt.Printf("\nScore B fitted to the arm 3 panel labels, %d of the %d findings labeled:\n", r.arm3N, len(r.rows))
	printStudy5Fit(study5ScoreB, "zero underestimates", r.arm3, r.arm3N)
	printChangedModelAmended(r.amended, r.main.n, r.outside.n)
}
