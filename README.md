# PAIN Scale Fit Data

This repository holds the labeled sets, the tie rulings, the fit record, the factor dossiers and
the code that fits the three PAIN Scale thresholds to the panel labels. It supports two uses: a check
of the published threshold figures, and a fit of new thresholds to the same labels.

The white paper The PAIN Scale specifies the model, and this repository uses the terms of that
paper. VER is the product that implements the model. The identifiers of the FedRAMP rule family
VER (for example VER-EVA-EFA) begin with the same letters and do not refer to the product.

## Fitting Procedure

The model maps each finding to one of four severity levels: Minimal, Narrow, Disruptive and
Debilitating. The rating calculation computes an adjusted score for each finding. The adjusted
score is divided by 21.0 and limited to the interval 0 to 1, which gives the normalized score.
Three thresholds on the normalized score separate the four severity levels.

A panel labeled each finding with one severity level, without access to its score. The fitting
code searches every monotone set of three thresholds. It keeps the set with the smallest ordinal
loss, which is the sum over all findings of the number of severity levels between the predicted
level and the panel label. Among sets with equal loss, it keeps the set with the widest margins.
The constrained fit accepts only thresholds that predict no severity level below the panel label.

## Running the Fit

The fitting code requires Go 1.22 or later and uses the Go standard library only. The first of
these commands, run from the repository root, fits the main labeled set. The second runs the
tests.

```sh
go run . fit -set golden -constrained
go test ./...
```

The subcommand `study5`, given in place of `fit`, computes the scores of Study 5 of the validation
plan and reports the four arms of its panel. It reads from `data/` the entries of the findings
(`study5_entries.json`), the journal of the replies (`study5_replies.jsonl`), the configuration of
the run (`study5_configuration.json`) and the label file of each arm: `study5_arm1_ratings.json`,
`study5_arm2_ratings.json`, `study5_ratings.json` for arm 3 and `study5_arm4_ratings.json`. An arm
that the configuration lists as stopped has no label file. The subcommand fails when an input is
absent, and when a label file differs from the labels that the journal gives.

The subcommand `impact-base`, given in place of `fit`, computes the impact-only base test of the
fit record. It recomputes the adjusted score of each finding of the main labeled set from the inputs
in `data/golden_vectors.json`, replaces the base score with the CVSS v3.1 Impact sub score, removes
the Privileges Required, User Interaction, EPSS and ransomware campaign offsets, or does both, fits
the thresholds again to the published panel labels, and prints the eight rows of the test. A test
holds the recomputed adjusted score equal to the recorded one for each finding, and holds the eight
rows equal to the figures of the fit record.

The subcommand `changed-model`, given in place of `fit`, computes the fit of the changed model that
the validation plan states in the section Model Change After the FedRAMP Reply of 14 December 2026.
The adjusted score of the changed model is score B of Study 5. The subcommand fits the three
thresholds to the published panel labels of the main labeled set under the zero-underestimate
condition and prints the fit beside the frozen model, score A at the frozen thresholds. It then
prints both models on the 41 labeled findings outside the main labeled set, every finding of the 135
whose level differs between the two models with its published panel label and its panel label of
arm 3, and the fit of score B to the panel labels of arm 3. It then prints the same fit for the changed
model after the changes, which are the two changes that the plan amendment of 15 December 2026 states.
It prints the findings whose score the two changes move, the three models on the 135 findings with the
frozen model without and with its KEV minimum rating, and the findings whose level differs between the
frozen model and the changed model after the changes. At the thresholds of the changed model after the
changes, it last prints the fit on each labeled set outside the main labeled set, the scores of the
three undeclared cross-tenant reads without and with the declared cross-tenant class, the
overestimates of the main labeled set beside
the findings with the published panel label Minimal that the frozen model classifies Narrow, and the
findings with no CVSS score. It reads the labeled sets, their ratings
and adjudication files and `study5_ratings.json` from `data/`, and it fails when an input is absent
or a finding has no published label. A test holds every figure equal to the figures of the first
run, which the fit record states.

The subcommand `backtest` computes the backtest of the exploitability test on public data, which the
fit record states in the section Backtest of the Exploitability Test. It reads the daily EPSS files,
the KEV catalog and the NVD yearly feeds from the directory that `-inputs` names, from local files
only, and it fetches nothing. It prints the measures M1 to M6 and writes `backtest_inputs.json`,
`backtest_kev_additions.json` and `backtest_snapshots.json` into the directory that `-out` names.
With `-sweep` it also computes M7 at six LEV cutoffs and four history windows and writes
`backtest_sweep.json`. The input files are not in this repository: `data/backtest_inputs.json`
names each one with its size and its SHA-256. The tests recompute the M1 table for 30 days before
the listing, the M2 row of the last snapshot day and two rows of M7 from the record files in
`data/` and hold each equal to the printed figures of the recorded run. The command below runs the
backtest with the sweep. INPUTS is the directory that holds the directories epss, kev and nvd, and
OUT is an empty directory.

```sh
go run . backtest -sweep -inputs INPUTS -out OUT
```

The subcommand `conversion` computes the measurement of the conversion of a CVSS v4.0 base vector to a
CVSS v3.1 base vector, which the fit record states in the section Measurement of the CVSS v4.0
Conversion. It reads the NVD yearly feeds from the directory nvd under the directory that `-inputs`
names, from local files only, and it fetches nothing. It prints the comparison of each group of pairs,
the two largest sources, the count of the pairs whose source is the NVD, the assumed-vector substitute
and a diagnostic, and writes `conversion_measurement.json` into the directory that `-out` names. Feeds
that give no pair are an error, and the command then writes no record. The input files are not in this
repository. `data/conversion_measurement.json` names each feed with its size, its SHA-256 and its
timestamp. The tests convert golden vectors computed by hand, measure a built feed and check the
committed record. A test of the source repository, which the export does not include, holds every
figure of the section of the fit record equal to the committed record. The command below runs the
measurement. INPUTS is the directory that holds the directory nvd, and OUT is an empty directory.

```sh
go run . conversion -inputs INPUTS -out OUT
```

The subcommands `study5-residuals`, `bootstrap` and `study4-a` compute the residual study, the
bootstrap intervals and Part A of Study 4, which the fit record states in the sections Residual Study
of the Fit to the Panel Labels of Arm 3, Bootstrap Intervals of the Thresholds and Study 4, Part A.
Each reads the labeled sets and the files of Study 5 from `data/`, prints its tables as Markdown and
writes no file. `bootstrap` draws 2,000 resamples of each of three fits from a PCG generator with
the seed 20261221, and `-replicates N` and `-seed N` change the two values. The tests check the
positive controls of each subcommand and pin figures of its first run. A test of the source
repository, which the export does not include, holds every cell of Tables 41 to 52 and each figure
in the text of the three sections equal to the figures that the subcommands compute, and under the
race detector it compares the leave-one-out figures with their recorded values. The commands below
print the three reports.

```sh
go run . study5-residuals
go run . bootstrap
go run . study4-a
```

The subcommand `study5-sheet` writes the labeling sheet of Study 5 to `data/study5_labeling_sheet.md`
and the entries of the four arms of that study to `data/study5_entries.json`. It reads the labeled
sets and their published sheets from `data/`. A test holds both files equal to a fresh run.

The subcommand `study5-panel` composes the requests of the panel of Study 5 from
`data/study5_entries.json`. Each request holds one system prompt, the paragraph of one persona
followed by the instruction of one arm, and one user message, the entry of one finding in that arm.
The panel sends 6,480 requests: four arms, 135 findings, four personas and three replies. With
`-dry-run` the subcommand prints each request as one JSON object per line, with the keys `n`,
`arm`, `persona`, `id`, `reply`, `system` and `user`, and it prints the count on the error stream.
It sends nothing. Without `-dry-run` the subcommand sends each request through the sender command
that `-sender PATH` names, with the arguments that each `-sender-arg VALUE` gives, in order. Without
`-sender` it fails, and this repository ships no sender command. The runner appends every attempt to
`study5_replies.jsonl`, resumes from that file, and records the model, its version, the prompts and
the token sums in `study5_configuration.json`. Each record of the journal holds a digest of the
system prompt and of the user message of its request: the first eight bytes of the SHA-256 of the
text, each half byte written as one letter from a to p. A resume or a report refuses a record whose
request differs from the one that the current prompts and entries give. A run holds `study5_panel.lock` in the data directory while it runs, and refuses
to start while that file exists. `-parallel N` sets the number of workers of each arm, from 1 to 16.

The sender command follows a fixed protocol. For each request it reads one JSON object with the keys
`system` and `user` and a line feed on its standard input, and it prints one JSON object with exactly
the keys `text`, `model`, `stop`, `input` and `output`: the reply, the model version, the stop
reason, and the counts of input and output tokens. Started with the final argument `describe` and an
empty input, it prints one JSON object with exactly the keys `developer`, `model` and `sampling`,
none of them empty, and the runner starts it so once before the first request. A non-zero exit or an
output of another shape stops the run. `-max-input N` and `-max-output N` stop the run before a
request once the summed input tokens or the summed output tokens of the journal reach N, and the
default of each is 8,000,000. A run with a higher limit resumes. The tests hold the nine prompt
texts and the four arms equal to the validation plan.

Table 1 lists the options of the fit command.

Table 1. Options of the fit command.

| Option | Meaning |
|---|---|
| `-out` | The directory that holds the sets. The default is `data`. |
| `-set` | The set to fit: `golden` (the default), `exposure`, `non_host` or `probe`. |
| `-constrained` | Adds the fit that permits no underestimate, and its verdict. |

## Published Figures

The tests fit the published files and assert the figures in Table 2.

Table 2. Figures that the tests assert.

| Figure | Value |
|---|---|
| Main labeled set size | 94 findings |
| Normalizing maximum | 21.0 |
| Thresholds of the frozen model (Narrow, Disruptive, Debilitating) | 0.1095, 0.3083, 0.4924 |
| Exact matches | 84 of 94 (89.4%) |
| Leave-one-out accuracy | 89.4% |
| Fleiss kappa | 0.874 |
| First 90 findings: Fleiss kappa | 0.897 |
| First 90 findings: exact matches | 80 of 90 (88.9%) |
| Thresholds of the changed model after the changes (Narrow, Disruptive, Debilitating) | 0.1500, 0.3362, 0.4714 |

The first 90 findings are the main labeled set without G125, G126, G127 and G128. Under the race
detector (`go test -race`), the tests skip the leave-one-out row and log the skip.

The thresholds, the exact matches and the leave-one-out accuracy above the last row are figures of the
frozen model, which `go run . fit` reproduces. The fit record keeps them as the record of that earlier
model. Versions 2.0 and 3.0 of the paper state the changed model after the changes, whose thresholds are
those of the last row. The subcommand `changed-model` computes them, and the fit
record states its other figures in the section Changed Model.

## Names in the Files and in the Program Output

The file names, the field names and the program output were written before the paper took its
final terms. They are unchanged, so that each data file is byte for byte the file that the fit
read. Table 3 maps each name to the term of the paper.

Table 3. Names in the files and in the program output, and the corresponding terms of the paper.

| Name in the files or the output | Term in the paper |
|---|---|
| golden set, `golden_*` files | Main labeled set |
| quadrant set, `quadrant_*` files | Adversarial set (G125 to G128) |
| vector | Finding in a labeled set |
| scalar, adjusted scalar, impact scalar | Adjusted score |
| normalized scalar | Normalized score |
| word, band | Severity level |
| cut, word threshold | Threshold |
| under-call, over-call | Underestimate, overestimate |
| consensus | Panel label |
| adjudication | Ruling of the scoring owner on a 2-2 split |
| rater | Panel persona |
| denominator, maximum impact scalar | Normalizing maximum |
| FIT HOLDS, FIT BREAKS | The constrained fit met, or did not meet, the acceptance bars |

## Results That Can and Cannot Be Recomputed

The threshold fit, the agreement figures and the leave-one-out figures can be recomputed from this
repository. Three results cannot: the parameter sweep over the offset-scaling rules, the parameter
sweep over the size of the cross-tenant data-access term, and the fits of the two substitute base
scores, which the assumed vectors later replaced. They require the scoring code, which is not
published. Each `*_vectors.json` file records
the adjusted score that the scoring code produced.

The fit record also reports a baseline: thresholds fitted to the CVSS base score alone. To recompute
it, replace the adjusted score of each finding of the main labeled set with its base score, replace
the normalized score with the base score divided by 21.0, and run the fit. The tests do not assert
the baseline figures.

## Files

Table 4 lists the contents of the repository. The sets other than the main labeled set are
exposure, non_host, quadrant and probe.

Table 4. Contents of the repository.

| Path | Content |
|---|---|
| `data/golden_vectors.json` and one such file per other set | The inputs of each finding, its adjusted score and its normalized score |
| `data/golden_ratings.json` and one such file per other set | The severity level that each persona assigned to each finding |
| `data/adjudication.json` and `data/non_host_adjudication.json`, `data/probe_adjudication.json`, `data/quadrant_adjudication.json` | The severity level ruled for each 2-2 split |
| `data/golden_labeling_sheet.md` and one such file per other set | The sheets that the personas labeled, with the score withheld |
| `data/golden_labels.template.json` and one such file per other set | Empty label templates, one per set |
| `data/study5_labeling_sheet.md` | The sheet of Study 5. It shows no CVSS score, exposure tier, KEV, EPSS or ransomware field, and it shows each narrative and asset context unchanged |
| `data/study5_entries.json` | The entry of each finding in each of the four arms of Study 5, and the listed terms that mark it |
| `data/study5_replies.jsonl` | The journal of the replies of the panel of Study 5: one record for each attempt, with the text of the reply and its level, or no level when the reply is not valid |
| `data/study5_configuration.json` | The configuration of the run of the panel of Study 5: the model, its version, the prompts, the token sums and the arms that stopped |
| `data/study5_arm1_ratings.json`, `data/study5_arm2_ratings.json` and `data/study5_arm4_ratings.json` | The label file of arm 1, arm 2 and arm 4 of Study 5: the severity level of each persona for each finding, from the levels of its valid replies in the journal |
| `data/study5_ratings.json` | The label file of arm 3 of Study 5, in the form of the label files of the other arms |
| `data/backtest_inputs.json` | The input files of the backtest of the exploitability test: the name, size and SHA-256 of each daily EPSS file, of the KEV catalog and of each NVD yearly feed, and the model version and score date of each EPSS file |
| `data/backtest_kev_additions.json` | The KEV additions of the backtest: for each, the EPSS percentile and the LEV value read 1, 7 and 30 days before its listing, and the CVSS vector of the NVD feeds as downloaded on 21 December 2026, which is the same for each read |
| `data/backtest_snapshots.json` | The counts of the backtest on each snapshot day, and the count of CVEs by the source of their CVSS vector |
| `data/backtest_sweep.json` | The 24 cells of M7 of the backtest: the LEV condition at six LEV cutoffs and four history windows, and for each summed group the count of distinct CVEs behind its summed count of listings |
| `data/conversion_measurement.json` | The measurement of the conversion of a CVSS v4.0 base vector to a CVSS v3.1 base vector by the rule of Table 6a: the name, size, SHA-256 and timestamp of each NVD yearly feed, the rule of the pair selection and the rule of the last conversion row, the counts of each group of pairs, of the assumed-vector substitute and of the diagnostic, the two largest sources, and the count of the pairs whose source is the NVD |
| `data/study5_replies_discarded.jsonl` | The 83 records of the first run of the panel of Study 5, of 10 December 2026, which no label uses. Each record holds the level that the rule of 9 December 2026 in the validation plan gave its reply |
| `FIT_RECORD.md` | The fit record: procedure, results, the rulings on 2-2 splits, the refit and the limitations |
| `VALIDATION_PLAN.md` | The validation plan: the method and the acceptance criteria of each study that tests a limit of the fit |
| `dossiers/` | One dossier for each of the eight FedRAMP evaluation factors |
| `*.go` | The fitting code and its tests |

The labeling sheets under `data/`, except the sheet of Study 5, are the original sheets that the
panel labeled, published unchanged below their title line.

The ruling file of the main labeled set is `adjudication.json`. The adversarial set is part of the
main labeled set, and its own files remain as the record of its labeling round.

## Labeling Panel

The panel is four prompted AI-model personas: a strict third-party assessor (`3pao`), a mission
owner (`mission`), an offensive red-team member (`redteam`) and a FedRAMP PMO reviewer (`pmo`).
They are not human assessors. Each persona labeled each set separately, without access to the
score. The Fleiss kappa therefore measures the consistency of four prompts to one model family. It
does not measure agreement between independent humans. The accountable scoring owner, who works
for the vendor of the product whose thresholds were fitted, resolved the 2-2 splits. No
independent human panel has validated the labels.

## License

Copyright 2026 38North Security. Table 5 states the license of each part of the repository.

Table 5. Licenses.

| Material | License | File |
|---|---|---|
| Go source (`*.go`) and `go.mod` | Apache License 2.0 | `LICENSE` |
| `data/`, `dossiers/`, `FIT_RECORD.md`, `VALIDATION_PLAN.md` and this README | Creative Commons Attribution 4.0 International (CC BY 4.0) | `LICENSE-DATA` |
