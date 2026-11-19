# PAIN Scale calibration sets

This repository holds the calibration material for the PAIN Scale word
thresholds. It contains the labeled calibration sets, the adjudication
records, the calibration record, the factor dossiers, and a harness that
fits the thresholds to the labels. Use it to check the published threshold
figures, or to fit your own thresholds to the same labels.

38North Security keeps the source of truth in its product repository. This
repository is an export of that material. A change made here does not flow
back.

## What the fit does

The PAIN Scale maps each finding to one of four severity words: minimal,
narrow, disruptive and debilitating. The scoring pipeline computes an Adjusted
impact scalar for each finding. The scalar is divided by 21.0 and clamped to
[0, 1], which gives the normalized scalar. Three thresholds on the normalized
scalar separate the four words.

A panel labeled each calibration vector with one word, blind to its scalar.
The fit searches every monotone triple of thresholds. It keeps the triple
with the smallest ordinal loss, which is the sum of the band distances
between the predicted word and the consensus word. Ties go to the triple with
the widest margins. The constrained fit accepts only triples that predict no
word below the consensus word.

## Run the fit

You need Go 1.22 or later. The harness uses the Go standard library only.

Run these commands from the repository root:

```sh
go run . fit -set golden -constrained
go test ./...
```

`-out` names the directory that holds the sets. It defaults to `data`.
`-set` takes `golden` (the default), `exposure`, `non_host` or `probe`.
`-constrained` adds the zero-under-call refit and its verdict.

The tests fit the shipped files and assert the locked figures:

| Figure | Value | Test |
|---|---|---|
| Golden set size | 94 vectors | `TestLockedGoldenFitReproduces` |
| Denominator | 21.0 | `TestLockedGoldenFitReproduces` |
| Thresholds (narrow, disruptive, debilitating) | 0.1095, 0.3083, 0.4924 | `TestLockedGoldenFitReproduces` |
| Exact match | 84 of 94 (89.4%) | `TestLockedGoldenFitReproduces` |
| Leave-one-out exact match | 89.4% | `TestLockedGoldenFitReproduces` |
| Fleiss kappa | 0.874 | `TestLockedGoldenFitReproduces` |
| Original 90-vector set: Fleiss kappa | 0.897 | `TestOriginalNinetyVectorFitReproduces` |
| Original 90-vector set: exact match | 80 of 90 (88.9%) | `TestOriginalNinetyVectorFitReproduces` |

The original set is the golden set without G125, G126, G127 and G128.

Under the race detector (`go test -race`), the test skips the leave-one-out
row, because 94 refits take minutes there. It logs that it skipped the row.
Run `go test ./...` without `-race` to assert it.

## Files

| Path | Content |
|---|---|
| `data/<set>_vectors.json` | Each vector's inputs, its Adjusted scalar and its normalized scalar |
| `data/<set>_ratings.json` | Each rater's word for each vector |
| `data/adjudication.json`, `data/<set>_adjudication.json` | The word chosen for each 2-2 tie |
| `data/*_labeling_sheet.md` | The blind sheets the raters labeled, with the scalar withheld |
| `data/*.template.json` | Empty label templates, one per set |
| `CALIBRATION.md` | The calibration record: method, results, adjudications and every relock |
| `dossiers/` | One dossier per scoring factor, plus `README.md` and `TEMPLATE.md` |
| `*.go` | The fit-only harness and its tests |

Two probe vectors, G129 and G130, carry the scalars the pipeline computed
before two input fixes merged on 2026-09-14. They record those defects as the
panel found them. The probe set never joins the fit, so no fitted figure
depends on them.

The golden adjudication file is `adjudication.json`. The other sets use
`<set>_adjudication.json`. The quadrant set is now part of the golden set.
Its files stay here as the record of its own labeling round.

## The labeling panel

The four raters are four prompted AI-model personas: a strict 3PAO assessor
(`3pao`), a mission owner (`mission`), an offensive red-teamer (`redteam`) and
a FedRAMP PMO reviewer (`pmo`). They are not human assessors. Each persona
labeled each set separately and blind to the scalar. The Fleiss kappa
therefore measures the consistency of four prompts to one model family. It
does not measure agreement between independent humans. The accountable
scoring owner, who works for the vendor of the scored product, adjudicated the
2-2 ties. Independent human validation of the labels is pending.

## What is not included, and why

- **The scoring pipeline.** The pipeline that computed each vector's Adjusted
  scalar is product code. It is not published. The PAIN Scale paper states
  its equations. 38North Security publishes the paper separately; it is not in
  this repository. Each vectors file records the scalar the pipeline produced,
  so the fit needs no pipeline.
- **The `generate`, `sweep` and `magnitude-sweep` commands.** `CALIBRATION.md`
  names these commands of the internal tool `vdr-calibrate`. Each one runs
  vectors through the pipeline, so none of them ships. The `fit` command here
  is the same code as `vdr-calibrate fit`.
- **Source paths.** The dossiers and `CALIBRATION.md` cite files in the
  product source, for example `internal/scoring/pain/policy.go`. Those paths
  do not resolve in this repository.
- **Internal references.** The source record cites internal tickets, planning
  labels and pull requests. Where a citation names a change that the sentence
  needs, the export writes a plain name for that change, for example "the EPSS
  fix". Where a citation only points to the ticket, the export deletes it.
  The export also leaves out operational notes that are not calibration
  evidence, such as deployment steps and references to internal documents.
  One such note remains: `dossiers/criticality.md` states the hosted service's
  setting for an asset that serves no agency (the zero agency count), because
  the paper states the same fact.

## Class names

The dossiers call the offset magnitudes "justified". The paper calls them
"asserted" because its definition of "justified" needs a falsifiable check and
a review cadence.

## License

Copyright 2026 38North Security.

| Material | License | File |
|---|---|---|
| Go source (`*.go`) and `go.mod` | Apache License 2.0 | `LICENSE` |
| `data/`, `dossiers/`, `CALIBRATION.md` and this README | Creative Commons Attribution 4.0 International (CC BY 4.0) | `LICENSE-DATA` |
