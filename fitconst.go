package main

// The four PAIN severity words, the locked word thresholds and the impact
// scalar denominator, as the fit reads them. They are copied from the scoring
// model the white paper describes, so the fit builds with the standard library
// alone. The tests in this repository hold the fit to these values.
const (
	wordMinimal      = "minimal"
	wordNarrow       = "narrow"
	wordDisruptive   = "disruptive"
	wordDebilitating = "debilitating"
)

// maxImpactScalar is the denominator that turns an Adjusted impact scalar
// into the normalized scalar the word thresholds cut: normalized = Adjusted /
// maxImpactScalar, clamped to [0, 1].
const maxImpactScalar = 21.0

// lockedThresholds is the published word-threshold triple: the lower bound of
// Narrow, Disruptive and Debilitating on the normalized scalar.
var lockedThresholds = triple{narrow: 0.1095, disruptive: 0.3083, debilitating: 0.4924}
