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
       pain-scale-fit study5-panel -dry-run [-out DIR] [-parallel N]
       pain-scale-fit study5-panel -sender PATH [-sender-arg VALUE]... [-out DIR]
                      [-parallel N] [-max-input N] [-max-output N]
       pain-scale-fit impact-base [-out DIR]
       pain-scale-fit changed-model [-out DIR]
  fit     read <set>_vectors.json, <set>_ratings.json and the adjudication file
          from DIR (default data, so run it from the repository root), fit the
          three word thresholds and report the fit; -constrained adds the
          zero-under-call refit and its verdict
  study5  compute the scores of Study 5 of the validation plan for the 135
          labeled findings, fit each score to the panel labels of that
          study and report the four arms of its panel; DIR must hold
          study5_entries.json, study5_replies.jsonl,
          study5_configuration.json, study5_ratings.json and the label file
          of each other arm that did not stop, and the command fails when
          one is absent or a label file differs from the journal
  study5-sheet  write the labeling sheet of Study 5 of the validation plan
          and the entries of its four arms into DIR, as
          study5_labeling_sheet.md and study5_entries.json; the entry of
          arm 1 is the row of the published sheet of each labeled set
  study5-panel  compose the 6,480 requests of the panel of Study 5 from
          study5_entries.json in DIR; -dry-run prints each request as one
          JSON object per line and sends none; without -dry-run each request
          goes through the sender command that -sender names, with the
          arguments of each -sender-arg in order, and the command fails when
          no -sender is given; this repository ships no sender command
          The sender command reads one JSON object with the keys system and
          user on its input and prints one JSON object with exactly the keys
          text, model, stop, input and output. Started with the final
          argument describe, it prints one JSON object with the keys
          developer, model and sampling. A non-zero exit stops the run.
          -max-input N and -max-output N (default 8000000 each) stop the run
          before a request once the summed input or output tokens of the
          journal reach N, and study5_configuration.json records the model,
          its version and the sums
  impact-base  fit the three word thresholds of the main labeled set again
          with the CVSS v3.1 Impact sub score as the base, with the
          Privileges Required, User Interaction, EPSS and the
          ransomware campaign offsets removed, or both, and print the
          eight rows of the impact-only base test of the fit record
  changed-model  fit the three word thresholds of the changed model of the
          validation plan, score B of Study 5, to the published panel labels
          of the main labeled set, and print the fit beside the frozen model
          on the main labeled set and on the other labeled findings, every
          finding whose level differs between the two models, and the fit
          of score B to the panel labels of arm 3, then the same for the
          changed model after the plan amendment of 15 December 2026, with
          the three models before and after the KEV minimum rating; DIR
          must hold the labeled
          sets, their ratings and adjudication files and study5_ratings.json`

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
	case "study5-panel":
		err = cmdStudy5Panel(withDefaultOut(os.Args[2:]))
	case "impact-base":
		err = cmdImpactBase(withDefaultOut(os.Args[2:]))
	case "changed-model":
		err = cmdChangedModel(withDefaultOut(os.Args[2:]))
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
