//go:build !race

package main

// raceDetector reports whether the tests run under -race. See
// fit_race_test.go.
const raceDetector = false
