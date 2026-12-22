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
       pain-scale-fit backtest [-sweep] -inputs DIR -out DIR
       pain-scale-fit conversion -inputs DIR -out DIR
       pain-scale-fit study5-residuals [-out DIR]
       pain-scale-fit bootstrap [-replicates N] [-seed N] [-out DIR]
       pain-scale-fit study4-a [-out DIR]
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
          changed model after the changes, with the three models and the
          frozen model with its KEV minimum rating; DIR must hold the
          labeled sets, their ratings and adjudication files and
          study5_ratings.json
  backtest  compute the backtest of the exploitability test on public data:
          the directory that -inputs names holds the directories epss (the
          daily EPSS files), kev (the KEV catalog) and nvd (the NVD yearly
          feeds), which the command reads from local files only; print the
          measures M1 to M6 and write backtest_inputs.json,
          backtest_kev_additions.json and backtest_snapshots.json into the
          directory that -out names, which has no default; the command may
          write a cache of the parsed vectors into the nvd directory; -sweep
          also computes M7 at the LEV cutoffs 0.10 to 0.90 with the history
          windows all, 365, 180 and 90 days and writes backtest_sweep.json
  conversion  measure the conversion of a CVSS v4.0 base vector to a CVSS
          v3.1 base vector by the rule of Table 6a on public data: the
          directory that -inputs names holds the directory nvd (the NVD
          yearly feeds), which the command reads from local files only and
          does not write; print the figures of each group of pairs, the
          count of the pairs whose source is the NVD, the figures of the
          assumed-vector substitute and the diagnostic count, and write
          conversion_measurement.json into the directory that -out names,
          which has no default; feeds that give no pair are an error, and
          no record is then written
  study5-residuals  print, as Markdown tables, the residual study of the
          fit of the changed model after the changes to the panel labels of
          arm 3 of Study 5, and those labels by asset classification; DIR
          must hold the inputs of the study5 command
  bootstrap  print, as Markdown tables, the bootstrap intervals of the three
          thresholds of three zero-underestimate fits: -replicates N
          resamples (default 2000), drawn with replacement from the PCG
          generator at -seed N (default 20261221); DIR must hold the inputs
          of the study5 command
  study4-a  print, as Markdown tables, Part A of Study 4 with its amendment
          of 21 December 2026, the three classification-first forms
          included; DIR must hold the inputs of the study5 command`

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
	case "backtest":
		// No default -out: a run writes its record files, and the record in
		// data/ is not overwritten unless -out names it.
		err = cmdBacktest(os.Args[2:])
	case "conversion":
		// No default -out, for the reason of the backtest.
		err = cmdConversion(os.Args[2:])
	case "study5-residuals":
		err = cmdStudy5Residuals(withDefaultOut(os.Args[2:]))
	case "bootstrap":
		err = cmdBootstrap(withDefaultOut(os.Args[2:]))
	case "study4-a":
		err = cmdStudy4A(withDefaultOut(os.Args[2:]))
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
