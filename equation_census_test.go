package main

import (
	"math"
	"strings"
	"testing"
)

// The census compares the CVSS v3.1 base equation with the CVSS v3.1
// environmental equation over every base vector. The environmental score is
// taken with every requirement at Medium, whose weight is 1.0, and with every
// temporal metric Not Defined. Two scores are compared as whole tenths. The
// fit record states the figures of the census in the section Study 4, Part A:
// 80 of the 2,592 base vectors, the 3,552 pairs, 57 pairs that differ by at
// most 0.0145 (0.1 / 6.9) and 398 pairs that differ by at most 0.0282
// (0.2 / 7.1).

// The figures of the census.
const (
	censusVectors           = 2592
	censusEnvironmentalDiff = 80
	censusPairs             = 3552
	censusForm1Diff         = 57
	censusForm2Diff         = 398
	// censusCreditTolerance is the bound above which two credits differ.
	censusCreditTolerance = 1e-12
)

// The largest difference of credit of each form and the pair at which it
// occurs. Form 1 differs there by one tenth of a score of 6.9, and form 2 by
// two tenths of a score of 7.1. When several pairs share the largest
// difference, the first of them in census order is named.
const (
	censusForm1Largest   = 0.1 / 6.9
	censusForm1LargestAt = "CVSS:3.1/AV:P/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:L with C set to Low"
	censusForm2Largest   = 0.2 / 7.1
	censusForm2LargestAt = "CVSS:3.1/AV:P/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H with C set to Low"
)

// censusUnitWeights are the weights of 1.0 of the weighted base equation.
var censusUnitWeights = study4Requirements{1, 1, 1}

// censusMetrics are the eight CVSS v3.1 base metrics and their values, in the
// order of a vector string. The census order is the order of these values.
var censusMetrics = []struct {
	name   string
	values []string
}{
	{"AV", []string{"N", "A", "L", "P"}},
	{"AC", []string{"L", "H"}},
	{"PR", []string{"N", "L", "H"}},
	{"UI", []string{"N", "R"}},
	{"S", []string{"U", "C"}},
	{"C", []string{"H", "L", "N"}},
	{"I", []string{"H", "L", "N"}},
	{"A", []string{"H", "L", "N"}},
}

// censusCopy returns a copy of the metrics m.
func censusCopy(m map[string]string) map[string]string {
	c := make(map[string]string, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// censusAllVectors returns every CVSS v3.1 base vector in census order, each
// as a map of the eight base metrics.
func censusAllVectors() []map[string]string {
	vectors := []map[string]string{{}}
	for _, metric := range censusMetrics {
		next := make([]map[string]string, 0, len(vectors)*len(metric.values))
		for _, v := range vectors {
			for _, value := range metric.values {
				w := censusCopy(v)
				w[metric.name] = value
				next = append(next, w)
			}
		}
		vectors = next
	}
	return vectors
}

// censusVectorString writes the metrics m as a CVSS v3.1 vector string.
func censusVectorString(m map[string]string) string {
	parts := []string{study5CVSS31}
	for _, metric := range censusMetrics {
		parts = append(parts, metric.name+":"+m[metric.name])
	}
	return strings.Join(parts, "/")
}

// censusWeightedBase is the weighted base equation: the CVSS v3.1 base
// equation with each of the Confidentiality, Integrity and Availability values
// multiplied by a weight of w and the impact sub score that it computes from
// the three weighted values limited to 0.915.
func censusWeightedBase(m map[string]string, w study4Requirements) float64 {
	iss := math.Min(1-(1-w.c*study5CIA[m["C"]])*(1-w.i*study5CIA[m["I"]])*(1-w.a*study5CIA[m["A"]]), study4MISSCap)
	changed := m["S"] == "C"
	impact, pr := 6.42*iss, study5PRU[m["PR"]]
	if changed {
		impact, pr = 7.52*(iss-0.029)-3.25*math.Pow(iss-0.02, 15), study5PRC[m["PR"]]
	}
	if impact <= 0 {
		return 0
	}
	sum := impact + 8.22*study5AV[m["AV"]]*study5AC[m["AC"]]*pr*study5UI[m["UI"]]
	if changed {
		sum *= 1.08
	}
	return study5RoundUp(math.Min(sum, 10))
}

func TestEnvironmentalScoreAtMediumRequirementsAgainstBaseScore(t *testing.T) {
	vectors := censusAllVectors()
	if len(vectors) != censusVectors {
		t.Fatalf("the census holds %d base vectors, want %d", len(vectors), censusVectors)
	}
	environmentalDiffers, weightedDiffers := 0, 0
	for _, v := range vectors {
		base := study5BaseScore(v)
		environmental := study4Environmental(v, study4MediumRequirements, nil)
		if d := cvTenths(environmental) - cvTenths(base); d != 0 {
			environmentalDiffers++
			if v["S"] != "C" {
				t.Errorf("%s: the environmental score %.1f differs from the base score %.1f with Scope Unchanged",
					censusVectorString(v), environmental, base)
			}
			if d != 1 && d != -1 {
				t.Errorf("%s: the environmental score %.1f differs from the base score %.1f by %d tenths, want one",
					censusVectorString(v), environmental, base, d)
			}
		}
		if weighted := censusWeightedBase(v, censusUnitWeights); cvTenths(weighted) != cvTenths(base) {
			weightedDiffers++
			t.Errorf("%s: the weighted base score %.1f at weights of 1.0 differs from the base score %.1f",
				censusVectorString(v), weighted, base)
		}
	}
	if environmentalDiffers != censusEnvironmentalDiff {
		t.Errorf("the environmental score at Medium requirements differs from the base score for %d vectors, want %d",
			environmentalDiffers, censusEnvironmentalDiff)
	}
	if weightedDiffers != 0 {
		t.Errorf("the weighted base score at weights of 1.0 differs from the base score for %d vectors, want 0", weightedDiffers)
	}
}

// censusPair is a base vector V and the vector that equals V with the
// metrics of modified, each High in V, set to Low.
type censusPair struct {
	before, after map[string]string
	modified      map[string]string
	lowered       []string
}

func (p censusPair) String() string {
	return censusVectorString(p.before) + " with " + strings.Join(p.lowered, ", ") + " set to Low"
}

// censusAllPairs returns one pair for every non-empty subset of the High
// Confidentiality, Integrity and Availability metrics of each vector, in
// census order, a subset with C before a subset without it.
func censusAllPairs(vectors []map[string]string) []censusPair {
	var pairs []censusPair
	for _, v := range vectors {
		var high []string
		for _, k := range []string{"C", "I", "A"} {
			if v[k] == "H" {
				high = append(high, k)
			}
		}
		for subset := 1; subset < 1<<len(high); subset++ {
			p := censusPair{before: v, after: censusCopy(v), modified: map[string]string{}}
			for i, k := range high {
				if subset&(1<<i) != 0 {
					p.after[k], p.modified[k] = "L", "L"
					p.lowered = append(p.lowered, k)
				}
			}
			pairs = append(pairs, p)
		}
	}
	return pairs
}

// The credit of a pair under the base equation is 1 - B(V') / B(V). The
// credit of a pair under the environmental equation has two forms. Form 1 is
// 1 - E(V, the modified metrics) / B(V): the modified score comes from the
// environmental equation and the score before the countermeasure is the base
// score. Form 2 is 1 - E(V, the modified metrics) / E(V, none): both scores
// come from the environmental equation. B is the base score and E is the
// environmental score at Medium requirements.
func TestCreditOfBaseEquationAgainstEnvironmentalEquation(t *testing.T) {
	pairs := censusAllPairs(censusAllVectors())
	if len(pairs) != censusPairs {
		t.Fatalf("the census holds %d pairs, want %d", len(pairs), censusPairs)
	}
	environmental := func(v, modified map[string]string) float64 {
		return study4Environmental(v, study4MediumRequirements, modified)
	}
	forms := []struct {
		name      string
		before    func(v map[string]string) float64
		differ    int
		largest   float64
		largestAt string
	}{
		{"form 1", study5BaseScore, censusForm1Diff, censusForm1Largest, censusForm1LargestAt},
		{"form 2", func(v map[string]string) float64 { return environmental(v, nil) },
			censusForm2Diff, censusForm2Largest, censusForm2LargestAt},
	}
	for _, f := range forms {
		differ, largest, largestAt := 0, 0.0, ""
		for _, p := range pairs {
			baseCredit := 1 - study5BaseScore(p.after)/study5BaseScore(p.before)
			environmentalCredit := 1 - environmental(p.before, p.modified)/f.before(p.before)
			d := math.Abs(baseCredit - environmentalCredit)
			if d <= censusCreditTolerance {
				continue
			}
			differ++
			if p.before["S"] != "C" {
				t.Errorf("%s: the credit of %s differs with Scope Unchanged", f.name, p)
			}
			if d > largest+censusCreditTolerance {
				largest, largestAt = d, p.String()
			}
		}
		if differ != f.differ {
			t.Errorf("%s: the credit differs for %d pairs, want %d", f.name, differ, f.differ)
		}
		if math.Abs(largest-f.largest) > censusCreditTolerance {
			t.Errorf("%s: the largest difference of credit is %.6f, want %.6f", f.name, largest, f.largest)
		}
		if largestAt != f.largestAt {
			t.Errorf("%s: the largest difference of credit is at %s, want %s", f.name, largestAt, f.largestAt)
		}
	}
}
