package main

import (
	"fmt"
	"math"
	"slices"
)

// The derived score of Part A of Study 4 takes the asset context of a finding
// from the CVSS v3.1 environmental equation (specification section 7.3)
// instead of from asserted offsets. The requirements of the applied
// classification are the confidentiality, integrity and availability
// requirements, and the exposure tier of the frozen model selects one
// modified metric under Table 1 of the plan. The changed model after the
// changes reads no exposure tier, so its derived score modifies no base
// metric.

// The weights of a High, a Medium and a Low requirement (CR, IR and AR).
const (
	study4High   = 1.5
	study4Medium = 1.0
	study4Low    = 0.5
)

// study4MISSCap is the largest Modified Impact Sub Score of the specification.
const study4MISSCap = 0.915

// study4Requirements are the confidentiality, integrity and availability
// requirements of one classification, as weights.
type study4Requirements struct{ c, i, a float64 }

// study4MediumRequirements sets every requirement at Medium. With no modified
// metric, the environmental score then equals the base score of the vector
// for the vectors of the labeled findings, which is positive control 3.
var study4MediumRequirements = study4Requirements{study4Medium, study4Medium, study4Medium}

// study4Table1 gives the requirements of each classification, as the paper
// states them.
var study4Table1 = map[string]study4Requirements{
	study5ClassBoundary:     {study4High, study4High, study4Medium},
	study5ClassIdentity:     {study4High, study4High, study4High},
	study5ClassMultiTenant:  {study4High, study4High, study4High},
	study5ClassSingleTenant: {study4High, study4High, study4Medium},
	study5ClassFedProc:      {study4Medium, study4High, study4Medium},
	study5ClassNonFedProc:   {study4Low, study4Medium, study4Medium},
	study5ClassAncillary:    {study4Low, study4Low, study4Low},
}

// The names of the two forms of the derived score.
const (
	study4Form1 = "derived score, form 1 (environmental score alone)"
	study4Form2 = "derived score, form 2 (environmental score with the terms that have no environmental metric)"
)

// study4Environmental returns the CVSS v3.1 environmental score of the base
// metrics m under the requirements r, with each metric of mod in place of the
// base metric of the same name. The temporal metrics are not defined and
// weigh 1, so the outer Roundup of the specification returns its input.
func study4Environmental(m map[string]string, r study4Requirements, mod map[string]string) float64 {
	metric := func(k string) string {
		if v, ok := mod[k]; ok {
			return v
		}
		return m[k]
	}
	miss := math.Min(1-(1-r.c*study5CIA[metric("C")])*(1-r.i*study5CIA[metric("I")])*(1-r.a*study5CIA[metric("A")]), study4MISSCap)
	changed := metric("S") == "C"
	impact, pr := 6.42*miss, study5PRU[metric("PR")]
	if changed {
		impact, pr = 7.52*(miss-0.029)-3.25*math.Pow(miss*0.9731-0.02, 13), study5PRC[metric("PR")]
	}
	if impact <= 0 {
		return 0
	}
	sum := impact + 8.22*study5AV[metric("AV")]*study5AC[metric("AC")]*pr*study5UI[metric("UI")]
	if changed {
		sum *= 1.08
	}
	return study5RoundUp(math.Min(sum, 10))
}

// study4Modified returns the modified metric that an exposure tier selects
// under Table 1 of the plan for the base metrics m, or none. Public-
// Unauthenticated modifies no metric. Public-Authenticated sets Modified
// Privileges Required to Low when the base value is None. Internal-Routable
// sets Modified Attack Vector to Adjacent when the base value is Network.
// Restricted-Segmented sets Modified Attack Vector to Local when the base
// value is Network or Adjacent.
func study4Modified(tier string, m map[string]string) (map[string]string, error) {
	switch tier {
	case impactBaseTierPublicUnauthenticated:
	case impactBaseTierPublicAuthenticated:
		if m["PR"] == "N" {
			return map[string]string{"PR": "L"}, nil
		}
	case impactBaseTierInternalRoutable:
		if m["AV"] == "N" {
			return map[string]string{"AV": "A"}, nil
		}
	case impactBaseTierRestrictedSegmented:
		if m["AV"] == "N" || m["AV"] == "A" {
			return map[string]string{"AV": "L"}, nil
		}
	default:
		return nil, fmt.Errorf("unknown exposure tier %q", tier)
	}
	return map[string]string{}, nil
}

// study4Form is one score of the derived-score analysis on the findings with
// a vector: its fit, its Kendall rank correlation with the adjusted score of
// the model, its verdict and the findings whose level differs from the model.
type study4Form struct {
	name      string
	fit       study5Fit
	tau       float64
	candidate bool
	diffs     []study4Diff
}

// study4Diff is one finding whose severity level differs between a form and
// the model, each at its fitted thresholds.
type study4Diff struct {
	id                 string
	model, form, label int
}

// study4Derived holds the derived-score analysis of one model against one
// set of labels: the model and its two forms on the n findings that have a
// vector and a label in that set.
type study4Derived struct {
	model, labels, n int
	forms            []study4Form
}

// study4DerivedAnalysis computes the derived-score analysis of model against
// labels. fit fits the thresholds of each score with no underestimate
// permitted. A finding with no vector or no label in the set is left out of
// every score.
func study4DerivedAnalysis(findings []study4Finding, model, labels int, fit func([]labeledPoint) study5Fit) study4Derived {
	var kept []study4Finding
	for _, x := range findings {
		if x.vector != nil && x.labels[labels] != residualNoLabel {
			kept = append(kept, x)
		}
	}
	scalars := make([][]float64, 3)
	for _, x := range kept {
		scalars[0] = append(scalars[0], x.scalar(model, x.terms[model]))
		scalars[1] = append(scalars[1], x.env[model])
		scalars[2] = append(scalars[2], x.scalar(model, x.derivedTerms(model)))
	}
	names := []string{study4ModelNames[model], study4Form1, study4Form2}
	forms := make([]study4Form, len(names))
	points := make([][]labeledPoint, len(names))
	residualEach(len(names), func(k int) {
		points[k] = study4Points(kept, scalars[k], labels)
		forms[k] = study4Form{name: names[k], fit: fit(points[k]), tau: study4Kendall(scalars[k], scalars[0])}
	})
	forms[0].tau = math.NaN()
	model0 := forms[0].fit
	for k := 1; k < len(forms); k++ {
		f := &forms[k]
		f.candidate = model0.feasible && f.fit.feasible && f.fit.exact >= model0.exact && f.fit.under <= model0.under
		for i, p := range points[k] {
			lm, lf := model0.t.predict(points[0][i]), f.fit.t.predict(p)
			if lm != lf {
				f.diffs = append(f.diffs, study4Diff{id: p.id, model: lm, form: lf, label: p.rank})
			}
		}
	}
	return study4Derived{model: model, labels: labels, n: len(kept), forms: forms}
}

// study4Points returns the findings as the fit reads them, each with the
// normalized score of its scalar and its label in the set labels.
func study4Points(findings []study4Finding, scalars []float64, labels int) []labeledPoint {
	points := make([]labeledPoint, len(findings))
	for i, x := range findings {
		points[i] = labeledPoint{id: x.f.ID, title: x.f.Title, norm: study5Norm(scalars[i]), rank: x.labels[labels]}
	}
	return points
}

// study4Kendall returns the Kendall rank correlation tau-b of x and y, or NaN
// when one of them holds only ties.
func study4Kendall(x, y []float64) float64 {
	var concordant, discordant, tiedX, tiedY, pairs float64
	for i := range x {
		for j := i + 1; j < len(x); j++ {
			dx, dy := study4Sign(x[i]-x[j]), study4Sign(y[i]-y[j])
			pairs++
			if dx == 0 {
				tiedX++
			}
			if dy == 0 {
				tiedY++
			}
			switch dx * dy {
			case 1:
				concordant++
			case -1:
				discordant++
			}
		}
	}
	d := math.Sqrt((pairs - tiedX) * (pairs - tiedY))
	if d == 0 {
		return math.NaN()
	}
	return (concordant - discordant) / d
}

// study4Sign returns the sign of v.
func study4Sign(v float64) int {
	switch {
	case v > 0:
		return 1
	case v < 0:
		return -1
	}
	return 0
}

// printStudy4Derived prints the derived-score analysis of each model against
// each set of labels, after the findings that it leaves out.
func printStudy4Derived(res *study4Result) {
	fmt.Print("\n## Analysis 2. A Score Derived From the CVSS v3.1 Environmental Equation\n\n")
	fmt.Println("Form 1 is the CVSS v3.1 environmental score of the vector of the finding. Form 2 adds to it the terms " +
		"that have no environmental metric, at their values in the model. Each score is fitted with no underestimate " +
		"permitted, on the same findings and the same labels. A form is a candidate when its exact matches are at least " +
		"those of the model and its underestimates are no more than those of the model.")
	fmt.Printf("\nFindings with no CVSS v3.0 or v3.1 vector, left out of this analysis, %d: %s\n", len(res.noVector), changedModelIDs(res.noVector))
	for _, d := range res.derived {
		fmt.Printf("\n### %s, %s\n\n%d findings.\n\n", study4Title(study4ModelNames[d.model]), study4LabelNames[d.labels], d.n)
		residualHeader("Score", residualColExact, "Overestimates", "Underestimates", residualColLoss, "Leave-one-out",
			residualColThresholds, "Kendall tau-b with the adjusted score", "Verdict")
		for k, f := range d.forms {
			verdict := study5NotAvailable
			if k > 0 {
				verdict = study5IsNotCandidate
				if f.candidate {
					verdict = study5IsCandidate
				}
			}
			residualRow(f.name, fmt.Sprint(f.fit.exact), fmt.Sprint(f.fit.over), fmt.Sprint(f.fit.under), fmt.Sprint(f.fit.loss),
				residualLOO(f.fit), residualTriple(f.fit.t), study4Tau(f.tau), verdict)
		}
		for _, f := range d.forms[1:] {
			fmt.Printf("\nFindings whose severity level differs between the model and %s, %d:\n\n", f.name, len(f.diffs))
			if len(f.diffs) == 0 {
				continue
			}
			residualHeader(residualColFinding, "Level of the model", "Level of the form", residualColLabel)
			for _, x := range f.diffs {
				residualRow(x.id, rankWord[x.model], rankWord[x.form], rankWord[x.label])
			}
		}
	}
}

// study4Tau formats a rank correlation, or n/a for none.
func study4Tau(v float64) string {
	if math.IsNaN(v) {
		return study5NotAvailable
	}
	return fmt.Sprintf("%.4f", v)
}

// study4Title returns s with its first letter in upper case.
func study4Title(s string) string {
	if s == "" {
		return s
	}
	b := []byte(s)
	if b[0] >= 'a' && b[0] <= 'z' {
		b[0] -= 'a' - 'A'
	}
	return string(b)
}

// study4NoVector returns the ids of the findings with no vector, in the order
// of findings.
func study4NoVector(findings []study4Finding) []string {
	var ids []string
	for _, x := range findings {
		if x.vector == nil {
			ids = append(ids, x.f.ID)
		}
	}
	return slices.Clip(ids)
}
