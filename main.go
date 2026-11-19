// Command pain-calibrate fits the three PAIN Scale word thresholds to the
// labeled calibration sets in data/ and reports the fit. See README.md.
package main

import (
	"fmt"
	"os"
)

const usageText = `usage: pain-calibrate fit [-out DIR] [-set golden|exposure|non_host|probe] [-constrained]
  fit   read <set>_vectors.json, <set>_ratings.json and the adjudication file
        from DIR (default data, so run it from the repository root), fit the
        three word thresholds and report the fit; -constrained adds the
        zero-under-call refit and its verdict`

func main() {
	if len(os.Args) < 2 || os.Args[1] != "fit" {
		fmt.Fprintln(os.Stderr, usageText)
		os.Exit(2)
	}
	if err := cmdFit(withDefaultOut(os.Args[2:])); err != nil {
		fmt.Fprintln(os.Stderr, "pain-calibrate:", err)
		os.Exit(1)
	}
}

// withDefaultOut adds "-out data" when the arguments carry no -out flag, so
// the command reads the shipped sets when it runs from the repository root.
func withDefaultOut(args []string) []string {
	for _, a := range args {
		if a == "-out" {
			return args
		}
	}
	return append(append([]string(nil), args...), "-out", "data")
}
