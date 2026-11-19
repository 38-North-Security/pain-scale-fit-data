# <Factor name>

Classification: **calibrated | justified | justified N/A** (per layer if mixed — see README taxonomy)

## Definition

The FedRAMP 20x VER-EVA-EFA definition of this factor, quoted, with the source cited. Follow with VER's operational reading of that definition in one or two sentences.

## Data source

The concrete inputs this factor reads: model fields, ingested feeds, scanner outputs, configuration. Cite the code paths that carry each input. State freshness characteristics (sync cadence, backfill behavior) where they affect the factor's honesty.

## Formula

The exact treatment: offsets, predicates, thresholds, floors, ceilings, buckets. Every constant appears with its shipped value and the code path that holds it. Use the same notation as the published equation where applicable.

## Derivation

Per constant: how its value was chosen.

- For calibrated constants: the ground-truth set, labeling methodology, inter-rater statistics, fitting procedure, lock/version mechanism, and reopen conditions.
- For judgment constants: the rationale, the alternatives weighed, the falsifiable check (if any) that would move the value, and the review cadence.

Never blend the two. A reviewer must be able to tell, per constant, which kind of backing it has.

## Orthogonality

Walk every existing round, offset, and signal this factor could double-count. For each candidate overlap: why it is not a double-count, or the recorded finding and ticket if it is. Deliberate crossovers (e.g., a floor that also affects urgency) are named as designed exceptions with their rationale.

## Composition

Where the factor enters the pipeline: which round or lane, what it can and cannot move (score, word, N-rating, deadline), and its interaction with the calibrated layers. State explicitly whether the factor is score-moving or score-inert, and what gates a change to that status.

## Code alignment

The verification that this dossier matches the shipped code: the files and identifiers checked, the date of the check, and any divergence found (with its ticket). A dossier is wrong the moment the code moves without it; changes to the cited code must update this section in the same change.

## External positioning

The established external treatment of this factor — CVSS specification metrics, SSVC decision points, EPSS methodology, CISA KEV practice, as applicable — and where VER matches or deliberately diverges, with rationale. Cite public sources a reviewer can follow.

## Disclosed limits

What this treatment does not cover, measure, or validate. Include data-quality dependencies (e.g., inventory completeness), populations where the factor is not computable, and any layer above or below that can change the factor's effective meaning.

## Classification justification

Why the declared classification is honest, referencing the derivation section. For calibrated: what the fit validates and what it does not. For justified: the statement that no empirical fit is claimed. For justified N/A: the survey summary and reopen triggers.
