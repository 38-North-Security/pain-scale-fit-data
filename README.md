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
plan. It reads the panel labels of that study from `data/`, and it fails until those labels are
published.

The subcommand `study5-sheet` writes the labeling sheet of Study 5 to `data/study5_labeling_sheet.md`
and the entries of the four arms of that study to `data/study5_entries.json`. It reads the labeled
sets and their published sheets from `data/`. A test holds both files equal to a fresh run.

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
| Thresholds (Narrow, Disruptive, Debilitating) | 0.1095, 0.3083, 0.4924 |
| Exact matches | 84 of 94 (89.4%) |
| Leave-one-out accuracy | 89.4% |
| Fleiss kappa | 0.874 |
| First 90 findings: Fleiss kappa | 0.897 |
| First 90 findings: exact matches | 80 of 90 (88.9%) |

The first 90 findings are the main labeled set without G125, G126, G127 and G128. Under the race
detector (`go test -race`), the tests skip the leave-one-out row and log the skip.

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
