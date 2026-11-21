# PAIN Scale fit data

This repository holds the labeled sets, the tie rulings, the fit record, the factor dossiers and
the code that fits the three PAIN Scale thresholds to the panel labels. Use it to check the
published threshold figures, or to fit your own thresholds to the same labels.

The white paper The PAIN Scale specifies the model. This repository uses the terms of that paper.
VER means the product that implements the model. The FedRAMP rule family VER (for example
VER-EVA-EFA) has the same letters.

## What the fit does

The model maps each finding to one of four severity levels: Minimal, Narrow, Disruptive and
Debilitating. The rating calculation computes an adjusted score for each finding. The adjusted
score is divided by 21.0 and limited to the interval 0 to 1, which gives the normalized score.
Three thresholds on the normalized score separate the four severity levels.

A panel labeled each finding with one severity level, without access to its score. The fit
searches every monotone set of three thresholds. It keeps the set with the smallest ordinal loss,
which is the sum over all findings of the number of severity levels between the predicted level
and the panel label. Among sets with equal loss it keeps the set with the widest margins. The
constrained fit accepts only thresholds that predict no severity level below the panel label.

## Run the fit

You need Go 1.22 or later. The fit code uses the Go standard library only.
Run these commands from the repository root:

```sh
go run . fit -set golden -constrained
go test ./...
```

`-out` names the directory that holds the sets. It defaults to `data`.
`-set` takes `golden` (the default), `exposure`, `non_host` or `probe`.
`-constrained` adds the fit that permits no underestimate, and its verdict.

## The figures

The tests fit the published files and assert these figures:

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
detector (`go test -race`) the tests skip the leave-one-out row and log that they skipped it.

## Names in the files and in the program output

The file names, the field names and the program output were written before the paper took its
final terms. They are kept, so that the data files stay byte for byte the files that the fit
read. This table maps each name to the term of the paper.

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

## What you can and cannot re-run

The threshold fit, the agreement figures and the leave-one-out figures re-run from this tree. Three
results do not: the parameter sweep over the offset-scaling rules, the parameter sweep over the
size of the cross-tenant data-access term, and the fits of the two substitute base scores. They
need the scoring code, which is not published. Each `*_vectors.json` file records the adjusted
score that the scoring code produced.

## Files

| Path | Content |
|---|---|
| `data/golden_vectors.json` and one such file per other set | The inputs of each finding, its adjusted score and its normalized score |
| `data/golden_ratings.json` and one such file per other set | The severity level that each persona assigned to each finding |
| `data/adjudication.json` and `data/non_host_adjudication.json`, `data/probe_adjudication.json`, `data/quadrant_adjudication.json` | The severity level ruled for each 2-2 split |
| `data/golden_labeling_sheet.md` and one such file per other set | The sheets that the personas labeled, with the score withheld |
| `data/golden_labels.template.json` and one such file per other set | Empty label templates, one per set |
| `FIT_RECORD.md` | The fit record: procedure, results, the rulings on 2-2 splits, the refit and the limits |
| `dossiers/` | One dossier for each of the eight FedRAMP evaluation factors |
| `*.go` | The fit code and its tests |

The other sets are exposure, non_host, quadrant and probe.

The labeling sheets under `data/` are the original sheets that the panel labeled, published
unchanged below their title line.

The ruling file of the main labeled set is `adjudication.json`. The adversarial set is part of the
main labeled set, and its own files stay as the record of its labeling round.

Probe findings G129 and G130 carry adjusted scores computed before two changes to how the scoring
code reads its inputs. The probe set never joins the fit, so no fitted figure depends on them.

## The labeling panel

The panel is four prompted AI-model personas: a strict third-party assessor (`3pao`), a mission
owner (`mission`), an offensive red-team member (`redteam`) and a FedRAMP PMO reviewer (`pmo`).
They are not human assessors. Each persona labeled each set separately, without access to the
score. The Fleiss kappa therefore measures the consistency of four prompts to one model family. It
does not measure agreement between independent humans. The accountable scoring owner, who works
for the vendor of the product whose thresholds were fitted, resolved the 2-2 splits. No
independent human panel has validated the labels.

## License

Copyright 2026 38North Security.

| Material | License | File |
|---|---|---|
| Go source (`*.go`) and `go.mod` | Apache License 2.0 | `LICENSE` |
| `data/`, `dossiers/`, `FIT_RECORD.md` and this README | Creative Commons Attribution 4.0 International (CC BY 4.0) | `LICENSE-DATA` |
