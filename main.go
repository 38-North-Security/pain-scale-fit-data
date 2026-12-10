// Command pain-scale-fit fits the three PAIN Scale word thresholds to the
// labeled sets in data/ and reports the fit. See README.md.
package main

import (
	"fmt"
	"os"
)

const usageText = `usage: pain-scale-fit fit [-out DIR] [-set golden|exposure|non_host|probe] [-constrained]
       pain-scale-fit study5 [-out DIR]
       pain-scale-fit study5-sheet [-out DIR]
  fit     read <set>_vectors.json, <set>_ratings.json and the adjudication file
          from DIR (default data, so run it from the repository root), fit the
          three word thresholds and report the fit; -constrained adds the
          zero-under-call refit and its verdict
  study5  compute the scores of Study 5 of the validation plan for the 135
          labeled findings and fit each score to the panel labels of that
          study; DIR must hold study5_ratings.json, and the command fails
          when it does not
  study5-sheet  write the labeling sheet of Study 5 of the validation plan
          and the entries of its four arms into DIR, as
          study5_labeling_sheet.md and study5_entries.json; the entry of
          arm 1 is the row of the published sheet of each labeled set`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usageText)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "fit":
		err = cmdFit(withDefaultOut(os.Args[2:]))
	case "study5":
		err = cmdStudy5(withDefaultOut(os.Args[2:]))
	case "study5-sheet":
		err = cmdStudy5Sheet(withDefaultOut(os.Args[2:]))
	default:
		fmt.Fprintln(os.Stderr, usageText)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pain-scale-fit:", err)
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

// sheetName returns the file name of the published labeling sheet of a set.
func sheetName(set string) string {
	return set + "_labeling_sheet.md"
}
