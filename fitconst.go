package main

// The four PAIN severity words, the locked word thresholds and the impact
// scalar denominator, as the fit reads them. They are declared here, not read
// from the scoring package, so the fit builds with the standard library
// alone. In the source repository a unit test holds each value equal to the
// scoring package's own, so the two cannot drift apart.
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

// lockedThresholds is the installed word-threshold triple: the lower bound of
// Narrow, Disruptive and Debilitating on the normalized scalar.
var lockedThresholds = triple{narrow: 0.1095, disruptive: 0.3083, debilitating: 0.4924}
