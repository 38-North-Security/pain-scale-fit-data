//go:build race

package main

// raceDetector reports whether the tests run under -race. Under the race
// detector one leave-one-out refit of the golden set takes minutes, so the
// locked-figure tests skip that one figure there. A run without -race
// asserts it.
const raceDetector = true
