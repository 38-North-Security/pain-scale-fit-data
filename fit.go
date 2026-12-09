package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// wordRank orders the four PAIN severity words. The fit is a 1-D monotone
// 4-class cut on the normalized impact scalar.
var wordRank = map[string]int{
	wordMinimal: 0, wordNarrow: 1, wordDisruptive: 2, wordDebilitating: 3,
}

var rankWord = []string{wordMinimal, wordNarrow, wordDisruptive, wordDebilitating}

// fitVector is the part of one committed vector the fit reads: its ID, its
// title, and its computed scalar, raw and normalized. The vectors
// files carry the scenario inputs too; the fit ignores them.
type fitVector struct {
	ID         string  `json:"id"`
	Title      string  `json:"title"`
	Adjusted   float64 `json:"adjusted"`
	Normalized float64 `json:"normalized"`
}

// outDir reads a trailing "-out DIR" from args, defaulting to ".".
func outDir(args []string) string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-out" {
			return args[i+1]
		}
	}
	return "."
}

// Vector-set names for the -set flag and the per-set file prefixes.
const (
	setGolden   = "golden"
	setExposure = "exposure"
	setNonHost  = "non_host"
	setProbe    = "probe"
)

// setName reads an optional "-set NAME" from args and returns the vector-set
// name, golden by default.
func setName(args []string) (string, error) {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-set" {
			switch args[i+1] {
			case setGolden, setExposure, setNonHost, setProbe:
				return args[i+1], nil
			default:
				return "", fmt.Errorf("unknown vector set %q (want golden, exposure, non_host, or probe)", args[i+1])
			}
		}
	}
	return setGolden, nil
}

// labeledPoint is one golden vector joined with its consensus label.
type labeledPoint struct {
	id          string
	title       string
	norm        float64 // normalized impact scalar in [0,1]
	rank        int     // consensus word rank
	provisional bool    // consensus was a non-majority tie-break, awaiting adjudication
	limited     bool    // the predicted word is held at or below disruptive
}

// triple is a candidate (Narrow, Disruptive, Debilitating) lower-bound set.
type triple struct{ narrow, disruptive, debilitating float64 }

func (t triple) predictRank(norm float64) int {
	switch {
	case norm >= t.debilitating:
		return 3
	case norm >= t.disruptive:
		return 2
	case norm >= t.narrow:
		return 1
	default:
		return 0
	}
}

// predict returns the rank t predicts for p. A limited point is not
// predicted above disruptive (rank 2), whatever its scalar. A point that is
// not limited takes predictRank unchanged, so a set without limited points
// fits exactly as before the limit existed.
func (t triple) predict(p labeledPoint) int {
	r := t.predictRank(p.norm)
	if p.limited && r > 2 {
		return 2
	}
	return r
}

// score returns the ordinal loss (sum of band-distance |predicted-actual|, the
// right objective for an ordinal target) and the exact-mismatch count.
func score(points []labeledPoint, t triple) (ordinal, mismatch int) {
	for _, p := range points {
		d := t.predict(p) - p.rank
		if d < 0 {
			d = -d
		}
		if d > 0 {
			mismatch++
			ordinal += d
		}
	}
	return ordinal, mismatch
}

func cmdFit(args []string) error {
	dir := outDir(args)
	constrained := hasFlag(args, "-constrained")

	var (
		vectors []fitVector
		ratings map[string]map[string]string
		adj     map[string]string
		err     error
	)
	set, vsErr := setName(args)
	if vsErr != nil {
		return vsErr
	}
	adjName := adjudicationFile(set)
	vectors, err = readFitVectors(filepath.Join(dir, set+"_vectors.json"))
	if err != nil {
		return err
	}
	ratings, err = readRatings(filepath.Join(dir, set+"_ratings.json"))
	if err != nil {
		return err
	}
	adj = readAdjudication(filepath.Join(dir, adjName)) // optional

	points, kappa, provisional, err := buildConsensus(vectors, ratings, adj)
	if err != nil {
		return err
	}

	best, minOrd := fitBest(points)
	reportFit(points, best, minOrd, kappa, ratings, provisional)
	if constrained {
		reportConstrained(points)
	}
	return nil
}

// adjudicationFile returns the name of a set's adjudication file. The golden
// set's file predates the -set naming, so it keeps its original name.
func adjudicationFile(set string) string {
	if set == setGolden {
		return "adjudication.json"
	}
	return set + "_adjudication.json"
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

// readFitVectors loads a committed <set>_vectors.json for the fit.
func readFitVectors(path string) ([]fitVector, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read vectors: %w", err)
	}
	var v []fitVector
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("parse vectors: %w", err)
	}
	return v, nil
}

// readRatings loads the per-rater labels: {rater: {id: word}}.
func readRatings(path string) (map[string]map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read golden_ratings.json (one entry per rater): %w", err)
	}
	var m map[string]map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse golden_ratings.json: %w", err)
	}
	if len(m) < 2 {
		return nil, fmt.Errorf("need >=2 raters for a fit, got %d", len(m))
	}
	return m, nil
}

// readAdjudication loads optional tie-break overrides {id: word}; missing file is fine.
func readAdjudication(path string) map[string]string {
	b, err := os.ReadFile(path)
	if err != nil {
		return map[string]string{}
	}
	var m map[string]string
	if json.Unmarshal(b, &m) != nil {
		return map[string]string{}
	}
	return m
}

// buildConsensus derives each finding's consensus label from the raters, plus
// Fleiss' kappa. Rule: adjudication override wins; else strict majority (>= a
// majority of raters); else a conservative lower-median tie-break flagged
// provisional (awaiting an adjudication.json entry).
func buildConsensus(
	vectors []fitVector, ratings map[string]map[string]string, adj map[string]string,
) (points []labeledPoint, kappa float64, provisional []string, err error) {
	raters := make([]string, 0, len(ratings))
	for r := range ratings {
		raters = append(raters, r)
	}
	sort.Strings(raters)
	nR := len(raters)
	majority := nR/2 + 1

	// item x category count matrix, for Fleiss kappa.
	var counts [][4]int

	for _, v := range vectors {
		var votes []int
		var cat [4]int
		for _, r := range raters {
			raw, ok := ratings[r][v.ID]
			if !ok || strings.TrimSpace(raw) == "" {
				return nil, 0, nil, fmt.Errorf("rater %q missing label for %s", r, v.ID)
			}
			rank, ok := wordRank[strings.ToLower(strings.TrimSpace(raw))]
			if !ok {
				return nil, 0, nil, fmt.Errorf("rater %q: bad word %q for %s", r, raw, v.ID)
			}
			votes = append(votes, rank)
			cat[rank]++
		}
		counts = append(counts, cat)

		rank, prov := resolveConsensus(votes, cat, majority)
		if o, ok := adj[v.ID]; ok { // adjudication override
			ar, ok := wordRank[strings.ToLower(strings.TrimSpace(o))]
			if !ok {
				return nil, 0, nil, fmt.Errorf("adjudication: bad word %q for %s", o, v.ID)
			}
			rank, prov = ar, false
		}
		if prov {
			provisional = append(provisional, v.ID)
		}
		points = append(points, labeledPoint{id: v.ID, title: v.Title, norm: v.Normalized, rank: rank, provisional: prov})
	}
	return points, fleissKappa(counts, nR), provisional, nil
}

// resolveConsensus picks the label: strict majority if one exists, else the
// lower-median (conservative) rank, flagged provisional.
func resolveConsensus(votes []int, cat [4]int, majority int) (rank int, provisional bool) {
	for r, c := range cat {
		if c >= majority {
			return r, false
		}
	}
	sort.Ints(votes)
	return votes[(len(votes)-1)/2], true // lower median
}

// fleissKappa measures inter-rater agreement across all raters and items.
func fleissKappa(counts [][4]int, n int) float64 {
	N := len(counts)
	if N == 0 || n < 2 {
		return math.NaN()
	}
	var pj [4]float64
	total := float64(N * n)
	for _, c := range counts {
		for j := 0; j < 4; j++ {
			pj[j] += float64(c[j])
		}
	}
	for j := 0; j < 4; j++ {
		pj[j] /= total
	}
	var Pbar float64
	for _, c := range counts {
		s := 0
		for j := 0; j < 4; j++ {
			s += c[j] * c[j]
		}
		Pi := (float64(s) - float64(n)) / float64(n*(n-1))
		Pbar += Pi
	}
	Pbar /= float64(N)
	var Pe float64
	for j := 0; j < 4; j++ {
		Pe += pj[j] * pj[j]
	}
	if Pe >= 1 {
		return 1
	}
	return (Pbar - Pe) / (1 - Pe)
}

// candidateCuts returns cut positions: midpoints between adjacent distinct
// scalars, plus sentinels below all and above all. Coincident cuts (an empty
// interior band) are searched by allowing a<=b<=c in fitBest.
func candidateCuts(points []labeledPoint) []float64 {
	uniq := map[float64]bool{}
	for _, p := range points {
		uniq[p.norm] = true
	}
	vals := make([]float64, 0, len(uniq))
	for v := range uniq {
		vals = append(vals, v)
	}
	sort.Float64s(vals)
	const eps = 1e-6
	cuts := []float64{clamp01(vals[0] - eps)}
	for i := 0; i+1 < len(vals); i++ {
		cuts = append(cuts, (vals[i]+vals[i+1])/2)
	}
	cuts = append(cuts, clamp01(vals[len(vals)-1]+eps))
	// Dedup after clamping so sentinels don't collide with a real midpoint.
	sort.Float64s(cuts)
	out := cuts[:1]
	for _, c := range cuts[1:] {
		if c != out[len(out)-1] {
			out = append(out, c)
		}
	}
	return out
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// fitBest brute-forces cut triples (a<=b<=c, so an interior band may be empty),
// minimizing ordinal loss, tie-broken by maximizing total margin so cuts sit in
// the widest gaps. Cuts are already clamped to [0,1] so the reported triple is
// the fitted classifier.
func fitBest(points []labeledPoint) (triple, int) {
	cuts := candidateCuts(points)
	norms := make([]float64, len(points))
	for i, p := range points {
		norms[i] = p.norm
	}
	if len(cuts) < 1 {
		return triple{}, math.MaxInt
	}
	bestOrd := math.MaxInt
	bestMargin := -1.0
	var best triple
	for a := 0; a < len(cuts); a++ {
		for b := a; b < len(cuts); b++ {
			for c := b; c < len(cuts); c++ {
				t := triple{cuts[a], cuts[b], cuts[c]}
				ord, _ := score(points, t)
				if ord > bestOrd {
					continue
				}
				margin := nearest(norms, t.narrow) + nearest(norms, t.disruptive) + nearest(norms, t.debilitating)
				if ord < bestOrd || margin > bestMargin {
					bestOrd, bestMargin, best = ord, margin, t
				}
			}
		}
	}
	return best, bestOrd
}

func nearest(sorted []float64, x float64) float64 {
	best := math.MaxFloat64
	for _, v := range sorted {
		if d := math.Abs(v - x); d < best {
			best = d
		}
	}
	return best
}

// thresholdInterval reports, for one threshold held against the fitted others,
// the contiguous [lo,hi] range of cut values that preserve the minimum ordinal
// loss — the identifiable interval (the fit resolves an interval, not a point).
func thresholdInterval(points []labeledPoint, best triple, which int, minOrd int) (lo, hi float64) {
	cuts := candidateCuts(points)
	lo, hi = math.NaN(), math.NaN()
	for _, c := range cuts {
		t := best
		switch which {
		case 0:
			t.narrow = c
			if !(t.narrow <= t.disruptive) {
				continue
			}
		case 1:
			t.disruptive = c
			if !(t.narrow <= t.disruptive && t.disruptive <= t.debilitating) {
				continue
			}
		case 2:
			t.debilitating = c
			if !(t.disruptive <= t.debilitating) {
				continue
			}
		}
		if ord, _ := score(points, t); ord == minOrd {
			if math.IsNaN(lo) || c < lo {
				lo = c
			}
			if math.IsNaN(hi) || c > hi {
				hi = c
			}
		}
	}
	return lo, hi
}

// loocv reports leave-one-out cross-validated exact-match accuracy: refit on
// n-1 points, predict the held-out one.
func loocv(points []labeledPoint) float64 {
	if len(points) < 3 {
		return math.NaN()
	}
	correct := 0
	for i := range points {
		train := make([]labeledPoint, 0, len(points)-1)
		train = append(train, points[:i]...)
		train = append(train, points[i+1:]...)
		t, _ := fitBest(train)
		if t.predict(points[i]) == points[i].rank {
			correct++
		}
	}
	return float64(correct) / float64(len(points))
}

func reportFit(points []labeledPoint, best triple, minOrd int, kappa float64, ratings map[string]map[string]string, provisional []string) {
	_, mismatch := score(points, best)
	n := len(points)

	fmt.Println("=== PAIN word-threshold fit ===")
	fmt.Printf("labeled findings: %d   raters: %d   Fleiss kappa: %.3f (%s)\n\n",
		n, len(ratings), kappa, kappaLabel(kappa))

	fmt.Println("Fitted triple (normalized 0..1):")
	fmt.Printf("  Thresholds{Narrow: %.4f, Disruptive: %.4f, Debilitating: %.4f}\n", best.narrow, best.disruptive, best.debilitating)
	fmt.Printf("  in Adjusted units (x%.1f): narrow %.2f | disruptive %.2f | debilitating %.2f\n\n",
		maxImpactScalar, best.narrow*maxImpactScalar, best.disruptive*maxImpactScalar, best.debilitating*maxImpactScalar)

	fmt.Println("Identifiable interval per threshold (flat-loss region; the fit resolves a range, not a point):")
	names := []string{"narrow      ", "disruptive  ", "debilitating"}
	for w := 0; w < 3; w++ {
		lo, hi := thresholdInterval(points, best, w, minOrd)
		fmt.Printf("  %s  [%.4f .. %.4f]  width %.4f\n", names[w], lo, hi, hi-lo)
	}

	fmt.Printf("\nFit quality: exact-match %d/%d (%.1f%%)   ordinal loss %d   %d misclassified\n",
		n-mismatch, n, 100*float64(n-mismatch)/float64(n), minOrd, mismatch)
	fmt.Printf("Max achievable exact-match with any monotone triple: %d/%d — the rest are label-vs-scalar conflicts a 1-D cut cannot resolve (see below).\n", n-mismatch, n)
	fmt.Printf("LOOCV exact-match accuracy: %.1f%%\n", 100*loocv(points))

	// Compare to the locked triple.
	pt := lockedThresholds
	po, pm := score(points, pt)
	fmt.Printf("Locked triple {%.4f, %.4f, %.4f}: %d misclassified, ordinal loss %d\n\n", pt.narrow, pt.disruptive, pt.debilitating, pm, po)

	// Per-word consensus scalar ranges; overlaps = irreducible ambiguity.
	fmt.Printf("Consensus scalar ranges (Adjusted x%.1f) per word:\n", maxImpactScalar)
	for r := 0; r < 4; r++ {
		lo, hi, cnt := math.MaxFloat64, -math.MaxFloat64, 0
		for _, p := range points {
			if p.rank == r {
				cnt++
				lo, hi = math.Min(lo, p.norm), math.Max(hi, p.norm)
			}
		}
		if cnt == 0 {
			fmt.Printf("  %-13s  (none)\n", rankWord[r])
			continue
		}
		fmt.Printf("  %-13s n=%2d  %.2f .. %.2f\n", rankWord[r], cnt, lo*maxImpactScalar, hi*maxImpactScalar)
	}

	if len(provisional) > 0 {
		fmt.Printf("\nPROVISIONAL labels (no majority; conservative tie-break used — adjudicate in adjudication.json): %s\n", strings.Join(provisional, ", "))
	}

	if mismatch > 0 {
		fmt.Println("\nMisclassified (label-vs-scalar conflicts — the model or offset signal, and the boundary noise):")
		sorted := append([]labeledPoint(nil), points...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].norm < sorted[j].norm })
		for _, p := range sorted {
			if pr := best.predict(p); pr != p.rank {
				flag := ""
				if p.provisional {
					flag = " (provisional)"
				}
				fmt.Printf("  %-4s Adjusted %5.2f  consensus %-12s predicted %-12s%s  %s\n",
					p.id, p.norm*maxImpactScalar, rankWord[p.rank], rankWord[pr], flag, p.title)
			}
		}
	}
}

func kappaLabel(k float64) string {
	switch {
	case math.IsNaN(k):
		return "n/a"
	case k < 0.2:
		return "slight"
	case k < 0.4:
		return "fair"
	case k < 0.6:
		return "moderate"
	case k < 0.8:
		return "substantial"
	default:
		return "almost perfect"
	}
}
