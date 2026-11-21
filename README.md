# PAIN Scale fit data

This repository holds the labeled sets, the adjudication records, the fit
record, the factor dossiers and the code that fits the PAIN Scale word
thresholds to the labels. Use it to check the published threshold figures,
or to fit your own thresholds to the same labels.

The record and the dossiers say VER for the product's vulnerability
evaluation and reporting capability. The FedRAMP rule family VER (for
example VER-EVA-EFA) has the same letters. The current path is the rating of
record. The legacy path is kept as a rollback target only.

## What the fit does

The PAIN Scale maps each finding to one of four severity words: minimal,
narrow, disruptive and debilitating. The impact calculation computes an
Adjusted impact scalar for each finding. The scalar is divided by 21.0 and clamped to
[0, 1], which gives the normalized scalar. Three thresholds on the normalized
scalar separate the four words.

A panel labeled each vector with one word, blind to its scalar. The fit
searches every monotone triple of thresholds. It keeps the triple with the
smallest ordinal loss, which is the sum of the band distances between the
predicted word and the consensus word. Ties go to the triple with the widest
margins. The constrained fit accepts only triples that predict no word below
the consensus word.

## Run the fit

You need Go 1.22 or later. The fit code uses the Go standard library only.
Run these commands from the repository root:

```sh
go run . fit -set golden -constrained
go test ./...
```

`-out` names the directory that holds the sets. It defaults to `data`.
`-set` takes `golden` (the default), `exposure`, `non_host` or `probe`.
`-constrained` adds the zero-under-call refit and its verdict.

## The figures

The tests fit the shipped files and assert these figures:

| Figure | Value |
|---|---|
| Golden set size | 94 vectors |
| Denominator | 21.0 |
| Thresholds (narrow, disruptive, debilitating) | 0.1095, 0.3083, 0.4924 |
| Exact match | 84 of 94 (89.4%) |
| Leave-one-out exact match | 89.4% |
| Fleiss kappa | 0.874 |
| Original 90-vector set: Fleiss kappa | 0.897 |
| Original 90-vector set: exact match | 80 of 90 (88.9%) |

The original set is the golden set without G125, G126, G127 and G128. Under
the race detector (`go test -race`) the tests skip the leave-one-out row and
log that they skipped it.

## What you can and cannot re-run

The threshold fit, the agreement figures and the leave-one-out figures re-run
from this tree. The scaling-rule sweep, the cross-tenant magnitude sweep and
the seed magnitude fits do not: they need the scoring code, which is not
published. Each vectors file records the scalar the scoring code produced.

## Files

| Path | Content |
|---|---|
| `data/golden_vectors.json` and one such file per other set | Each vector's inputs, its Adjusted scalar and its normalized scalar |
| `data/golden_ratings.json` and one such file per other set | Each rater's word for each vector |
| `data/adjudication.json` and `data/non_host_adjudication.json`, `data/probe_adjudication.json`, `data/quadrant_adjudication.json` | The word chosen for each 2-2 tie |
| `data/golden_labeling_sheet.md` and one such file per other set | The blind sheets the raters labeled, with the scalar withheld |
| `data/golden_labels.template.json` and one such file per other set | Empty label templates, one per set |
| `FIT_RECORD.md` | The fit record: method, results, the rulings on 2-2 splits, the refit and the disclosures |
| `dossiers/` | One dossier for each of the eight scoring factors |
| `*.go` | The fit code and its tests |

The other sets are exposure, non_host, quadrant and probe.

The labeling sheets under `data/` are the original instruments the panel
labeled, published unchanged below their title line.

The golden adjudication file is `adjudication.json`. The quadrant set is now
part of the golden set, and its files stay as the record of its own labeling
round.

Probe vectors G129 and G130 carry the scalars from before two input fixes.
The probe set never joins the fit, so no fitted figure depends on them.

## The labeling panel

The four raters are four prompted AI-model personas: a strict 3PAO assessor
(`3pao`), a mission owner (`mission`), an offensive red-teamer (`redteam`) and
a FedRAMP PMO reviewer (`pmo`). They are not human assessors. Each persona
labeled each set separately and blind to the scalar. The Fleiss kappa
therefore measures the consistency of four prompts to one model family. It
does not measure agreement between independent humans. The accountable
scoring owner, who works for the vendor of the scored product, adjudicated the
2-2 ties. No independent human panel has validated the labels.

## License

Copyright 2026 38North Security.

| Material | License | File |
|---|---|---|
| Go source (`*.go`) and `go.mod` | Apache License 2.0 | `LICENSE` |
| `data/`, `dossiers/`, `FIT_RECORD.md` and this README | Creative Commons Attribution 4.0 International (CC BY 4.0) | `LICENSE-DATA` |
