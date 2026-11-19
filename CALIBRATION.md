# PAIN word-threshold calibration record

Date: 2026-08-20 (re-locked same day after the offset-validation fix). Status: locked.

This is the evidence record for the three PAIN word thresholds in
`internal/scoring/pain/policy.go` (`DefaultPolicy`) and for the pain-mode
offset scaling rule in `internal/scoring/calculator/rounds.go`
(`ScaleRoleOffset`). It documents how both were derived, how well they fit,
what they do and do not certify, and when they must be re-run.

## Result

Locked triple (normalized 0..1, inclusive lower bounds):

| word boundary | normalized | Adjusted (x16.0) |
|---|---|---|
| Narrow        | 0.1438 | 2.30 |
| Disruptive    | 0.4047 | 6.47 |
| Debilitating  | 0.6678 | 10.69 |

Locked offset scaling rule (`ScaleRoleOffset`, pain path only): a POSITIVE
Round-1 classification or Round-2 exposure-tier offset is multiplied by the
finding's own base severity (`OffsetSeverityScale` = base/10, clamped);
discounts (negative offsets) and the Rounds-3/5 signal offsets apply flat.

Denominator: `pain.MaxImpactScalar = 16.0` (`policy.go`), the maximum Adjusted
the formula can produce on the pain path (CVSS 10 + class 2.5 + tier 0.75 +
exploitability 1.75 + proximate 1.0). The CWE-pair signal (+0.5) counts:
The NVD enrichment populates CWE for pain-mode tenants, so it can fire
on this path (golden G90 realizes 16.0 exactly). The stale-asset signal
(+0.25) stays excluded (ships disabled). `CalibrationPending` is `false`.

## Assessor disclosure (read before citing the kappa)

The labeling panel is four AI-model persona lenses (strict
3PAO, mission owner, offensive red-teamer, FedRAMP PMO / FIPS-199), each
prompted separately and blind to the scalar, not four humans. The Fleiss
kappa therefore measures the consistency of four prompted perspectives of a
model family, not human inter-rater reliability; treat it as a labeling
consistency check, not an independence claim. The 2-2 ties were adjudicated
by the accountable scoring owner (Austen Summers), i.e. by the vendor of the
product being calibrated. Both facts were adopted as disclosure requirements
at the 2026-08-20 risk-equation review (finding F3). An independent human
validation pass over the label set (or a 3PAO sign-off on it) is a tracked
pre-GA work item; until it lands, present this record as an internally
consistent calibration, not externally validated ground truth.

## Method

1. 90 golden findings (`cmd/vdr-calibrate/scenarios.go`) were run through the
   **real** adjusted-CVSS round runner (`internal/scoring/calculator`) in PAIN
   mode using the production default profile (`service.FedRAMP20xDefaults`),
   capturing each finding's true Adjusted scalar (`golden_vectors.json`). The
   harness reuses the production `RoundRunner.Run` and `BuildVulnFacts`, so
   there is no re-implementation drift (verified by adversarial code review).
   Four CWE-pair scenarios (G87-G90) cover the signal the NVD enrichment made live.
2. Four prompted AI-model personas (not human assessors; see the disclosure
   above) blind-labeled every finding on overall impact severity in context
   (scalar withheld), each through a different lens: strict
   3PAO, mission owner, offensive red-teamer, FedRAMP PMO / FIPS-199
   (`golden_ratings.json`). G87-G90 were labeled by the same four lenses,
   blind, and came back unanimous.
3. Consensus per finding is the strict majority; genuine 2-2 ties were
   adjudicated by the accountable owner (`adjudication.json`).
4. The offset scaling rule was chosen by a shape sweep (`vdr-calibrate sweep`):
   seven candidate rules (flat baseline; linear/sqrt/pow1.5 applied to both
   signs; the same three applied to positive offsets only), each run through
   the real pipeline and scored by its best-achievable threshold fit.
5. The triple was fit by minimizing ordinal loss (band distance, the correct
   objective for an ordinal target), tie-broken by margin.

## Shape sweep result (the offset-validation fix)

| rule | ordinal loss | exact | LOOCV | under-calls |
|---|---|---|---|---|
| flat (pre-fix)        | 11 | 79/90 | 84.4% | 1 (G48: real deserialization+tamper predicted narrow) |
| linear, both signs    | 11 | 79/90 | 78.9% | 0 |
| sqrt, both signs      | 11 | 79/90 | 84.4% | 0 |
| pow1.5, both signs    | 11 | 79/90 | 81.1% | 5 (real SQLi/SSRF/traversal predicted minimal) |
| **positive-only, any curve** | **10** | **80/90** | **88.9%** | **0** |

The three positive-only curves tie exactly on this set; linear was locked as
the simplest. Scaling both signs fails because shrinking the ancillary-asset
discount pushes trivia up as fast as shrinking the critical-asset inflation
pulls the diagonal-crossers down. The asymmetric rule attacks only the
inflation: asset role cannot make a finding more severe than the finding
itself supports, while a low-value asset's discount stays whole (erring
toward under-ranking trivia, the fail-safe direction).

## Fit quality

- Inter-rater agreement: **Fleiss kappa 0.897** (almost perfect).
- Exact match: **80 / 90 (88.9%)** — the maximum achievable by any monotone
  triple on these labels. Leave-one-out cross-validation: **88.9%** (equal to
  training, so not overfit).
- **Every residual misclassification over-calls severity; none under-calls.**
  The CI guard enforces this direction, not just the counts.
- The pre-fix locked triple ({0.1484, 0.4645, 0.6984} at denominator 15.5,
  read against the new vectors) misclassifies 15/90.

## Adjudications (2-2 panel splits)

| ID | finding | split | ruling | rationale |
|---|---|---|---|---|
| G11 | Config-file disclosure, ancillary segmented | 2 minimal / 2 narrow | minimal | recon-only on a throwaway asset |
| G49 | Unauthenticated KEV RCE on an ancillary segmented box | 2 narrow / 2 disruptive | disruptive | unauthenticated RCE is serious; the ancillary class offset already discounts it |
| G78 | Verbose stack-trace on the identity/secrets service | 2 minimal / 2 narrow | minimal | a stack trace is minimal effect |
| G82 | Authenticated cross-tenant federal record read, multi-tenant store | 2 narrow / 2 disruptive | disruptive | breaks the core multi-tenant isolation guarantee on federal data |

## Residual conflicts (what a 1-D cut cannot resolve)

The 10 residual misclassifications are all one-band OVER-calls:

- Eight low-severity findings the panel calls minimal still land just above
  the narrow cut (G11, G14, G19, G20, G36, G77, G78, G81). The severity
  scaling shrank their inflation (G77 fell from Adjusted 6.35 to 4.45) but
  they interleave with genuine narrows whose scalars are similar; the panel
  separates them by finding TYPE (hygiene/recon vs. actual data access),
  which no monotone function of (base, asset role) can express.
- G57 (narrow called disruptive) and G75 (disruptive called debilitating) are
  boundary noise in the conservative direction.

Do not relabel these to force a prettier fit. If the residual over-calls
matter operationally, the missing dimension is a finding-type signal, not a
different threshold.

## What this calibration does and does NOT certify

It certifies the **scaling rule and the cut given the offset tables**: how the
asset-role offsets combine with the finding's own severity, and where the four
severity words fall on the resulting scalar. It does **not** validate the
offset-table magnitudes themselves (classification, exposure, exploitability,
proximate values in `service.FedRAMP20xDefaults`), nor the word-to-N lattice
or the criticality ceiling (never calibrated; the ceiling was changed to
limit only the breadth lift at the 2026-08-20 risk-equation review, F5,
because the old hard cap contradicted the panel's G49 label — that change is
below the word level and leaves this record's thresholds untouched).

## Production input fidelity (2026-09-09 walkthrough disclosures)

The calibration ran on harness-set facts. In production, several load-bearing
inputs are weaker than their in-code documentation claims; the calibrated core
is unchanged, but a reader must know what feeds it. A fix for each of the
first five limits below has since merged; the list records the inputs as they stood at the walkthrough.

- **`HasCVSS` is satisfied by a bare vector string with base 0.** Production
  never derives a base score from the vector, so a vector-only finding
  suppresses both seeds and zeroes every severity-scaled role offset.
- **`ScannerSeverity` is the shared catalog row's severity** — first writer, any
  source, any tenant, never updated. A rescan that upgrades severity never moves
  the seed, and a severity-less pushed finding is laundered to "medium" at
  catalog create, which makes the calibrated "unknown severity seeds 0"
  fail-safe unreachable.
- **`ReachabilityObserved` is satisfied by any payload-supplied
  `is_internet_reachable`**, including the generic API push path, so the
  "scanner-asserted" rationale for the ExposureImpact gate does not hold there
  (the `ReachabilityObserved` laundering finding).
- **A declared misconfiguration carrying a port falls through both seeds** to
  base 0; the same payload without the port seeds 9.0.
- **The EPSS top-5% signal did not fire in production before the EPSS fix (now
  fixed)**: the `av.epss_percentile` fact had no production writer, so the
  signal fired only inside this calibration harness. The locked thresholds were
  fit assuming the offset fires; production could not supply the fact, and the
  UI displayed a live percentile from a different table. Production fidelity of
  the EPSS signal was impaired until the EPSS fix landed. The fix feeds the fact live
  at scoring load from the global EPSS tables (latest `vdr.epss_history` row for
  the CVE, else the `vdr.epss_scores` snapshot), mirroring the UI, so the live
  pipeline now supplies the offset the calibration assumes. This harness is
  unchanged — it still sets the fact directly and was always faithful. Scores
  computed before the EPSS fix landed carry the impaired-fidelity caveat; a recalc
  moves them toward the calibrated regime.
- **Boundary disclosures** (locked, not defects): `high` and `critical` both
  seed 9.0, so at the scored/unscored boundary removing a real 7.5 CVSS score
  raises the seed to 9.0 — locked within the calibrated class; and the
  group-level rater zeroes all seed inputs, so a seeded finding can rate severe
  at asset level and near-minimal in the group view (deliberate; parity audit
  of the group view). The public-data-exposure +0.5 gates on the winning
  classification's ConfReq=High attribute, not a federal name-match: custom
  classifications that never set ConfReq simply never fire it (fail-safe
  direction).

## Reopen conditions

Re-run this calibration (relabel or refit) if any of these change, because
each shifts the adjusted scalar the thresholds cut:

- any offset table value (`service.FedRAMP20xDefaults`),
- the `ScaleRoleOffset` rule or the `OffsetSeverityScale` curve,
- enabling the stale-asset signal or the disabled role/interaction
  signals (also raises `MaxImpactScalar`),
- a change to which signals are enabled or to the round set,
- the CEL predicate text of any enabled signal: the predicate
  selects which findings receive the offset, so editing it (e.g. EPSS
  `>= 0.95` -> `>= 0.05`) shifts the scored distribution the thresholds were
  fit against, even with the offset unchanged.

The envelope guard now covers enabled-signal predicate text
(`CalibratedEnvelopeChecksum`, re-locked for that change): a predicate edit on a
pain-mode tenant fails the recalc and the cutover closed and loud, exactly like
an offset edit, rather than silently re-scoring under an uncalibrated regime.

The countermeasure credit does **not** reopen this calibration: it
multiplies the adjusted scalar by (1 - credit) after the rounds, only ever
lowers it, and applies only to findings covered by a compounding-mode
countermeasure. The golden set carries no countermeasures, so every scalar
this record's thresholds were fit on is unchanged, and the credit cannot
raise `MaxImpactScalar`. The credit's own magnitude is pinned separately by
`TestCountermeasureCredit_GoldenScenarios` (`cmd/vdr-calibrate`).

The credit policy adds two constants (`internal/scoring/calculator/pain_credit.go`),
both **author judgment, not calibrated** — they too do not reopen this record
(the golden set carries no countermeasures) and are assessor-reviewable
alongside the other uncalibrated magnitudes:

- `MaxCompoundingCredit = 0.90` — the global cap on a finding's total
  compounding credit, so stacked operator-entered reductions cannot approach
  100% and erase a finding's inherent impact.
- `MinFloorRelaxCredit = 0.50` — the minimum credit that may relax the KEV N4
  floor. **Validated-only tightening:** the gate reads the VALIDATED-ONLY compounded
  credit (compounding only the human-approved, non-KSI countermeasures
  applicable to the finding), not the full credit. Before that tightening the gate
  paired the full credit with a bool ("was any contributing countermeasure
  approved"), which a token-validated countermeasure could launder an
  unreviewed one's share through — e.g. an approved 5% mitigation compounded
  with an unreviewed 60% one reached a full credit of 0.62, satisfying the old
  gate on credit that was 0.57 unvalidated. The full credit still applies to
  the scalar exactly as before; only the gate comparison changed, and it is a
  strict tightening (the floor relaxes in a subset of the cases it used to).
  Below the minimum validated-only credit, an actively-exploited finding stays
  on N4.

  **Approval tightening (2026-09-23): the credit itself is now approval-gated.**
  A third credit constant, `MaxSelfServeCredit = 0.50`
  (`internal/scoring/calculator/pain_credit.go`), caps the credit that
  operator-entered (unapproved) countermeasures may reach on their own:
  `PainCredit.EffectiveFraction = min(Fraction, max(MaxSelfServeCredit,
  ValidatedFraction))` is what the recalculation applies to the scalar, while
  the raw `Fraction` still compounds exactly as before for the audit trail.
  From the adversarial review (red-team finding 5, adopted 2026-09-11)
  and the PAIN white-paper fresh-eyes review (2026-09-20, findings A7/A8/B1 —
  the worked G126 case: a non-KEV debilitating 10.88 finding rated minimal on
  a full unapproved 0.90 stack). Below the threshold self-serve credit is
  unchanged, and when the validated-only figure clears the threshold the full
  compounded credit applies exactly as before the approval gate (approved-inclusive
  credit unchanged); a single 0.50 threshold applies to declared-fact findings
  too — a stricter declared-fact gate (cross_tenant_access / public-data) is
  deferred as a separate policy ruling. Deploy consequence: a non-KEV
  finding's deadline follows the credited rating, so tenants relying on large
  unapproved credit move both the severity word and the SLA clock upward at
  the next recalculation (the band-move re-anchor — the intended
  score-moving; rollout via `vdr-admin recompute-tenant`). Author judgment,
  not calibrated (the golden set carries no countermeasures — does not reopen
  this record), joining `MaxCompoundingCredit` and `MinFloorRelaxCredit` in
  the still-author-judgment set recorded in the addendum below.

### Addendum, 2026-09-11: what the U5-U8 refit moved from author judgment to grounded

The "What this calibration does and does NOT certify" section above and the
credit-policy disclosure just above this addendum both draw a line between what this
record certifies (the cut and the scaling rule, given the offset tables) and
what stays author judgment (the offset-table magnitudes, the word-to-N
lattice, the criticality ceiling, the KEV floor level, the credit
constants). The campaign's U5-U8 stages (this file's "The
quadrant and probe panel round", "The U7 constrained refit", and "The U8
base-independent cross-tenant impact term" sections above) ran a real
adversarial refit against that line, on new evidence the original 2026-08-20
lock did not have. Recording what moved and what did not, so a reader does
not have to re-derive it from the sections above:

**Moved from a single-round lock to a refit-and-hold verdict, with new
evidence behind it:**

- **The threshold triple itself** was not merely re-affirmed; it was
  challenged by four new labeled quadrant vectors (G125-G128) chosen
  specifically to probe under-sampled regions of the label space, refit
  under a zero-under-call constrained search, found to BREAK at U7 (no
  compliant triple existed against the pre-U8 mechanism — the constrained
  optimum collapsed the disruptive and debilitating bands), and only re-locked
  at U8 after a mechanism change (the cross-tenant term) closed the gap the
  break exposed. A triple that survives being deliberately attacked with
  adversarial exemplars, rather than one that was simply never challenged,
  is stronger evidence than the original single-round fit alone. Locked at
  {0.1095, 0.3083, 0.4924} @ 21.0, kappa 0.874, LOOCV 89.4% equal to
  training, zero under-calls, against the merged 94-vector set.
- **The magnitude T=5.0** for the new cross-tenant term was not authored by
  inspection; it was swept mechanically (`vdr-calibrate magnitude-sweep`,
  1.00 through 8.00) against the same zero-under-call acceptance bar, and the
  selection rule (smallest passing T) was fixed before the sweep ran, not
  chosen after seeing results. The passing plateau (5.00-8.00) means the
  locked value is not a knife-edge fit to one label set; T=5.0 is the
  least-distortion point of a four-unit-wide passing range, not a coin flip
  within it.
- **The classification-offset severity-scaling rule** (`ScaleRoleOffset`,
  positive-only, linear) was carried unchanged through the U5-U8 refit and
  survived a real test of that survival: the U7 break was diagnosed as a
  label-vs-scalar ordering conflict the *scaling rule* could not have caused
  (no monotone threshold cut over the existing offset stack could express a
  cross-tenant read as catastrophic regardless of its CVSS-built scalar), and
  the fix the campaign chose was a new additive term, not a change to the
  scaling rule itself. The rule's constrained-search win margin (ordinal loss
  10 vs 11 against the next-best candidate, zero under-calls) is unchanged
  from the original 2026-08-20 shape sweep.

**Explicitly still author judgment, unchanged by U5-U8, and not re-grounded
by this refit:**

- **Every offset-table magnitude** (the classification ladder +2.5..-2.0, the
  exposure tiers, the exploitability signal offsets, the proximate signal
  offsets, the ExposureImpact/MisconfigImpact/PublicDataExposureOffset
  magnitudes). The refit tests whether the CUT is right given these tables;
  it does not fit the tables themselves. The full provenance memo remains a
  residual of the refinement campaign (see the criticality, reachability, proximate, and
  privilege factor dossiers, "Disclosed limits").
- **The word-to-N lattice and the criticality ceiling.** Neither was touched
  by U5-U8; both remain author policy, per "What this calibration does and
  does NOT certify" above.
- **The KEV floor level (N4) and its relaxation policy** (the credit policy's
  `MinFloorRelaxCredit = 0.50`, the N2 relaxed bottom). Unchanged, unreviewed
  by this refit.
- **The credit-policy constants** (`MaxCompoundingCredit = 0.90`,
  `MinFloorRelaxCredit = 0.50`) named just above this addendum. Still author
  judgment, not calibrated; the golden set carries no countermeasures, so
  U5-U8's refit (which reused the same golden/quadrant set) could not have
  touched them even incidentally.

**Re-grounding path for what remains judgment:** the offset-magnitude
provenance memo, and the standing pre-GA human label validation,
which covers every labeled set cited in this file, including the U6
quadrant/probe round — see the assessor disclosure at the top of this file
and in each dated section). Until the human label validation lands, every verdict in this file,
including the U8 re-lock, is an internally consistent calibration against an
AI-persona panel, not externally validated ground truth.

**Three plain statements a reader must not miss (2026-09-11):**

1. **The U8 term and the denominator move rest on two adjudicated ties.**
   The `CrossTenantDataAccessImpact` term (T=5.0) and the `MaxImpactScalar`
   move from 16.0 to 21.0 are carried by exactly two term-bearing vectors,
   G125 and G126, and **both were 2-2 panel splits adjudicated by the
   accountable owner** (`quadrant_adjudication.json`; the U6 section above).
   The four panel personas are also not four independent votes: on the
   decisive quadrant rows they resolved into two correlated blocs
   (disruptive vs debilitating), so the effective number of independent
   label sources under the U8 decision is closer to **two** than four. The
   term rests on a thin, owner-adjudicated evidence base, disclosed as such.
2. **The constrained fit deliberately over-calls.** The zero-under-call
   acceptance constraint pins each threshold to the most severe label any
   labeled vector at that scalar carries, so by construction **every
   residual misclassification is an over-call, never an under-call**. The
   "84/94 exact, 10 over-calls, 0 under-calls" result is the intended shape
   of a fail-safe fit, not evidence that the cut is centered on the labels;
   a centered fit would split its residuals both ways.
3. **Only the scalar→word cut is calibrated.** The word→N lattice
   (`MapToNRating`), every offset-table magnitude, the criticality ceiling,
   the KEV floor level (N4) and its relaxation policy, and the
   credit constants all remain **author judgment**, unchanged and
   un-grounded by U5-U8. The calibration certifies where the four severity
   words fall on the adjusted scalar given those tables; it certifies
   nothing about the tables themselves or the layers above the word.

Because the U8 term rests on the two adjudicated ties in statement 1,
**the U8 cross-tenant term must not be described as "calibrated" without
qualification until the human label validation confirms the G125/G126 labels
specifically.** Until then its honest status is **author-adjudicated**: the
mechanism and its magnitude were fit against an AI-persona panel whose
decisive labels were owner tie-breaks, not an independently validated
ground truth.

### Addendum, 2026-10-05: the offset-magnitude re-grounding path is closed by decision

The 2026-09-11 addendum above names "the offset-magnitude
provenance memo" as the re-grounding path for the offset-table magnitudes,
and lists the full memo as a residual of the refinement campaign. The campaign closed without that
memo as a separate document, so this addendum records where that path now
stands. The text above is left as written, per this file's append-only
convention.

- **Decision.** The offset-table magnitudes (the classification ladder, the
  exposure tiers, the exploitability, privilege, and known-threats signal
  offsets, the proximate signal offsets) stay **author judgment** as their terminal
  classification. The per-value rationale in each factor dossier's
  Derivation section is their provenance record; no further memo and no
  magnitude-fitting campaign is owed. The decision, its reasoning, and the
  triggers that would reopen it live in one place:
  `docs/implementation/scoring/factor-dossiers/README.md`, "Offset-magnitude
  grounding decision".
- **The impact-term magnitudes.** The 2026-09-11 list also names the
  ExposureImpact, MisconfigImpact, and PublicDataExposureOffset magnitudes.
  These are not offset tables, and no campaign memo is owed for them either:
  their provenance is their own section of this file (the exposure
  set, and the non-host set with its misconfiguration and
  public-data-exposure subsections), which states what each labeled set
  grounds and what stays judgment. The 2026-09-11 list calls them author
  judgment without qualification, while the reachability dossier classifies
  the ExposureImpact magnitudes as calibrated against the set; for
  these terms, their own sections are the authority, not that list.
- **What this supersedes.** In the 2026-09-11 addendum, two statements are
  superseded: the bullet holding the full provenance memo as a campaign
  residual, and the "re-grounding path" sentence naming that memo. Nothing
  else in this record moves: the locked triple, the denominator, the offset
  tables, and the envelope checksum are as recorded above.
- **The label-validation path stands.** The human label validation remains the standing pre-GA
  human validation of every labeled set in this file. Its agreement analysis
  is also the first reopen trigger for the offset magnitudes: disagreement
  concentrated along one classification, tier, or signal dimension puts that
  magnitude on a fitting path.

## The exposure set + the ExposureImpact term (calibrated 2026-08-21)

Date: 2026-08-21. Status: locked (the base-independent exposure impact term).

`exposure_vectors.json` (G91–G102) models internet-exposed services reported by
network-reachability scanning (Inspector shape): no CVSS vector or score.
Before the fix these findings scored near zero by construction (base 0, and
pain-mode role offsets scale by base/10 = 0), rating N1 even for an
internet-reachable database port on the multi-tenant federal data store.

Panel (same 4-lens blind process and the same disclosure as above: AI persona
lenses, not humans; sheet `exposure_labeling_sheet.md`, labels
`exposure_ratings.json`): Fleiss kappa 0.944; consensus 3 debilitating /
3 disruptive / 3 narrow / 3 minimal; no 2-2 ties, so no adjudication entries.
Against the pre-fix uniformly-zero scalars the best monotone triple achieved
3/12 — unfittable by thresholds alone, which, under the rule that labels and tolerances never move to force a fit, mandated a
mechanism change. The owner (Austen Summers) selected the **base-independent
exposure impact term** (over a severity-mapped CVSS-substitute base).

The adopted mechanism (`calculator.ExposureImpact`, applied in
`RoundRunner.Run`, pain path only): a finding with no CVSS, a
scanner-reported open port, and finding-level internet reachability seeds the
scalar with a severity-derived term (critical/high 9.0 · medium 5.0 · low 2.0 ·
info/unknown 0) and that term becomes the finding's effective severity for the
locked `ScaleRoleOffset` rule. Inert for adjusted_cvss tenants, CVSS-scored
findings, non-reachable findings, info-severity findings, and no-CVSS findings
with no reported port. The port requirement (from the exposure-set review) keeps the term on
the class the panel labeled — Inspector network-reachability findings all carry
a port — and off a no-CVSS package/config finding that merely sits on a
public-tier asset (its `is_internet_reachable` inferred from the tier, not
observed on a port). "Has CVSS" for the off-switch means a stored score OR a
vector, defined identically in production (`risk_analysis.go`) and the
calibration harness so the acceptance guard reflects production.

**Deploy consequence (not a calibration reopen).** Turning this on for a live
pain tenant re-rates its Inspector reachability findings (N1 up into calibrated
bands) at the next recalculation, but a plain recalc does NOT recompute
`mitigation_due_date` for standing findings, so those findings keep their
minimal-era SLA clocks until the cutover recompute runs (or a one-shot
due-date recompute is run out of band). Rating-moving deploys on a live pain
tenant must be paired with that due-date recompute; today only dev Client0 is
on pain.

Calibration result: the LOCKED triple above classifies all 12 exposure
vectors exactly (0 misclassified, ordinal loss 0) with no threshold change,
so the 90-vector record above does not reopen (its scalars are untouched —
verified byte-identical on regenerate). The three controls (G99 intended
HTTPS, G100 redirect listener, G101 internal-only SSH) stay minimal. Guard:
`TestCalibration_ExposureSetReproducesAtLockedTriple` (`cmd/vdr-calibrate`)
pins the term magnitudes, the scalars, the exact fit, and the no-under-call
direction. Reopen conditions for this section: any `ExposureImpact` magnitude,
the gating conditions, or anything in the main record's reopen list.

## The non-host set + the misconfig/public-data-exposure terms

Date: 2026-09-05. Status: locked (the misconfiguration impact term and the
public-data-exposure signal).

`non_host_vectors.json` (G103-G124, 22 scenarios) tests whether the locked
triple generalizes when the asset under the finding is not a host: container
images, S3 buckets, Lambda functions, security groups, databases, network
devices, and web applications, expressed through the real scoring drivers
(asset kind itself is not a scoring input; it feeds only the labeling sheet).

Panel (same 4-lens blind process and the same assessor disclosure as the main
record: AI persona lenses, not humans; sheet `non_host_labeling_sheet.md`,
labels `non_host_ratings.json`): Fleiss kappa 0.837 (almost perfect).
Consensus: 4 debilitating / 5 disruptive / 7 narrow / 6 minimal, one 2-2 tie.

Adjudication (owner: Austen Summers, 2026-09-05, `non_host_adjudication.json`):

| ID | finding | split | ruling | rationale |
|---|---|---|---|---|
| G111 | SSRF-class CVE in a Lambda dependency behind a public function URL | 2 narrow / 2 disruptive | narrow | the red-teamer/mission-owner technical reading is correct: a Lambda function has no instance-metadata service, so the classic SSRF credential-theft payoff is absent, and the workload is non-federal; the pipeline's disruptive becomes a tolerated over-call |

Against the pre-mechanism scalars the locked triple scored 14 exact, 6
one-band over-calls (G108, G111, G112, G116, G119, G120 - the tolerated
fail-safe direction), and **2 unanimous UNDER-calls** that made the set
unfittable by thresholds alone, which, under the rule that labels and tolerances never move to force a fit, mandated a
mechanism change (owner selection: Austen Summers, 2026-09-05, both terms in
the ExposureImpact precedent - bounded, tightly gated, pain path only, inert
for adjusted_cvss tenants):

- **G110** (over-privileged wildcard execution role, medium severity,
  Ancillary, Internal-Routable) sat at Adjusted -2.75: a no-CVSS, no-port
  misconfiguration seeds base 0, collects nothing positive (pain-mode role
  offsets scale by base/10), and only falls through the flat discounts - a
  structural zero against a unanimous narrow.
- **G106** (bucket policy grants public read of the multi-tenant federal
  record set, scanner CVSS 7.5) sat at 10.5625, 0.13 under the debilitating
  cut against a unanimous debilitating: the scanner scores the read
  primitive, not WHOSE data becomes readable.

### The misconfiguration impact term (`calculator.MisconfigImpact`)

A declared misconfiguration finding (`MisconfigFinding`, from the stored
`finding_class` being exactly `'misconfiguration'` at the load site), with no
CVSS score or vector and no reported open port (the port shape belongs to
ExposureImpact; the two seeds are mutually exclusive by construction) seeds
the scalar with a severity-derived term and
that term becomes the finding's effective severity for the locked
`ScaleRoleOffset` rule - mirroring ExposureImpact's shape exactly, for the
sibling no-CVSS class. Magnitudes: critical/high 9.0, medium 6.0, low 2.0,
info/unknown 0. Critical/high and low mirror the exposure ladder (no
in-set exemplar forces divergence, and the two no-CVSS ladders should agree
where nothing forces otherwise); medium departs (6.0 vs the exposure 5.0)
because the panel label makes 5.0 unfittable: G110's flat discounts total
-2.75, so any medium seed <= 5.05 lands it minimal (an under-call against the
unanimous narrow), and 6.0 places it at 3.25, mid-narrow, with real margin on
both cuts instead of knife-edged on one. Info seeds 0 (fail-safe): the G107
encryption-off hygiene control stays minimal at -2.75.

The misconfiguration class is gated on a real, stored finding-model
attribute, not a name match and not an inference: the production
vulnerability record's `finding_class` column (migration 000105), DECLARED
by the ingest source and normalized against the v1 allowlist
(`'misconfiguration'` only; anything else stores NULL), carried to the round
context as `MisconfigFinding`. This replaces the earlier `cve_id`-emptiness
inference, which was rejected as too broad: a no-CVE/no-CVSS/no-port Qualys
QID (EOL software, a best-practice check) or generic check finding is not a
misconfiguration and must not seed the term. In v1 only the generic/API
ingest path can declare the class; the scanner parsers (inspector, qualys,
nessus) declare nothing — no honest per-source signal exists yet — so their
findings store NULL. Blast radius of enabling the terms therefore is: **no
production finding seeds until a source declares the class.** The zero value
is fail-safe (an undeclared class and an unwired call site — e.g. the group
rater — both leave both terms off).

### The public-data-exposure signal (`calculator.PublicDataExposureOffset`)

A bounded additive +0.5 (the CWE-pair precedent, applied after the rounds)
for a declared misconfiguration finding (stored `finding_class` =
`'misconfiguration'`), with no reported port, whose
resolved exposure-tier offset is positive (within the calibrated envelope only
Public-Unauthenticated inflates; Public-Authenticated at 0.0 does not fire)
and whose winning classification carries a High confidentiality requirement
(the ratified FIPS-199 CR attribute from the classification-attribute work - the machine attribute
that says "public unauthenticated read of this asset's data is a
confidentiality catastrophe" - not a classification-name match). G106 lifts
10.5625 to 11.0625, debilitating, exact. In the calibrated envelope the
ConfReq-High classes are the two federal data stores (the labeled exemplar
pair G106/G108), Boundary Asset, and ID, Secrets & Control; the latter two
firing is the tolerated over-call direction, never an under-call. Verified
non-firing, by gate: G108 (Ancillary - class gate), G112 (reported port -
ExposureImpact owns port findings, and the G112/G94 matched pair keeps
identical scalars), every golden vector (all undeclared CVE findings), every
exposure vector (all port findings), G118 (an undeclared CVE finding; at
14.73 it must never receive the signal). The signal is additionally clamped
so it can never push a scalar past `MaxImpactScalar` (the typical no-CVE
declared misconfiguration realizably tops out at 15.75 because EPSS and
ransomware are CVE-keyed enrichments that cannot fire on it; for a
CVE-carrying declared misconfiguration the unconditional clamp holds the
invariant).

Implementation style: both terms are calculator terms in `rounds.go`, not
profile CEL signals, for the same reason as ExposureImpact - an
enabled-signal change trips the `CalibratedEnvelopeChecksum`
and would hard-stop recalcs on pain tenants until a re-lock ceremony;
calibrated mechanism constants live in code under the CI acceptance guards.

### Result at the locked triple

All 22 non-host vectors classify with **16 exact matches, the same 6 one-band
over-calls (G108, G111, G112, G116, G119, G120), and ZERO under-calls**; the
only band movements from the mechanism are the two mandated fixes (G110 to
narrow exact, G106 to debilitating exact). The locked triple and
`MaxImpactScalar` 16.0 are untouched. **The 102 fitted vectors are unchanged:
regenerating the golden and exposure sets with both terms live reproduces
`golden_vectors.json` and `exposure_vectors.json` byte-identically (verified
by git blob hash against the locked commits), along with their labeling
sheets and label templates.** Guard:
`TestCalibration_NonHostSetReproducesAtLockedTriple` (`cmd/vdr-calibrate`)
pins the term magnitudes, the 22 scalars, the exact-fit shape (exactly those
six over-call IDs, one band each), the no-under-call direction, the kappa
floor, and that every vector is majority-consensus or adjudicated.

### Class boundary kept out of the set (scenario author's note)

The no-CVSS/no-port misconfiguration shape appears in the set only on
Ancillary assets (G107 info, G110 medium). A **federal-data-store version of
that shape was deliberately kept out**: its scalar under any severity seed
interleaves the disruptive cut so tightly (e.g. a medium misconfiguration on
an Internal-Routable federal store computes 6.0 + 2.0*0.6 - 0.75 = 6.45,
0.02 under the disruptive cut) that plausible panel labels for it are not
separable from the in-set labels by any monotone triple - it would still be
unfittable, whatever the panel said. That is a documented boundary of this
calibration, not an oversight: the class needs its own exemplar set (and
possibly a data-sensitivity term) before the equation can claim a calibrated
word for it. Until then such findings rate by the misconfiguration seed and
the flat/scaled role offsets alone.

### Deploy consequence (not a calibration reopen)

Under the stored-class gate, deploying these terms moves NOTHING by itself:
every standing production finding has `finding_class` NULL (no source
declares the class in v1 — only the generic/API ingest path CAN declare it,
and nothing does yet), so no production finding seeds until a source starts
declaring the class. When a source does, its declared misconfiguration
findings re-rate at the next recalculation (structural zeros up into
calibrated bands, and qualifying public-data exposures up a band), but a
plain recalc does NOT recompute `mitigation_due_date` for standing findings,
so those findings keep their old-era SLA clocks until the cutover
recompute runs (or a one-shot due-date recompute is run out of band).
Rating-moving changes on a live pain tenant must be paired with that
due-date recompute; today only dev is on pain.

**Correction, 2026-09-11 (re: the "moves NOTHING" blast-radius
claim above).** The claim just above — that deploying these terms moves
nothing because "no source declares the class in v1" and "only the
generic/API ingest path CAN declare it, and nothing does yet" — is no
longer true. A parser change (merged 2026-09-10) made the **nessus** parser
declare `finding_class = 'misconfiguration'` for Policy-Compliance
plugin-family findings (verified: `internal/ingestion/parser/nessus/
parser.go` ~313, `PluginFamily == nessusPolicyCompliancePluginFamily`).
So two ingest paths now declare the class — the generic/JSON push path and
the nessus Policy-Compliance path — while **inspector and qualys still
declare nothing**. Consequence: a pain-mode tenant ingesting nessus
Policy-Compliance findings now seeds the calibrated `MisconfigImpact`
term (and, where the gates fire, `PublicDataExposureOffset`) on those
findings at the next recalculation, exactly as the calibration intends.
The scoring owner ruled this arming **intended** (2026-09-11). The rating-moving
deploy note above therefore applies to the nessus Policy-Compliance class
today, not merely to a hypothetical future source. The calibration itself
does not reopen (the term magnitudes and gates are unchanged; only a real
production source now exercises them).

Reopen conditions for this section: any `MisconfigImpact` magnitude,
`PublicDataExposureOffset`, either term's gating conditions (including the
stored `finding_class` class attribute — its allowlist values or the
exact-match gate — and the ConfReq-High / positive-tier-offset
gates), or anything in the main record's reopen list. The standing pre-GA
human label validation covers this set exactly as it covers the
golden and exposure sets: until it lands, present this as an internally
consistent calibration, not externally validated ground truth.

## Files and reproduction

- `golden_vectors.json` : the 90 findings and their pipeline-computed Adjusted (answer key).
- `golden_ratings.json` : the four AI-model personas' blind labels.
- `adjudication.json`   : the owner's tie-breaks.
- `pain_calibration_labeling_sheet.md` : the blind sheet used for labeling.
- Harness: `cmd/vdr-calibrate` (`generate` builds the vectors + sheet; `sweep`
  compares offset scaling rules; `fit` reports the triple, kappa, intervals,
  LOOCV, and the residual conflicts).

Reproduce:

```
go run ./cmd/vdr-calibrate generate -out ./internal/scoring/pain/calibration
go run ./cmd/vdr-calibrate sweep    -out ./internal/scoring/pain/calibration
go run ./cmd/vdr-calibrate fit      -out ./internal/scoring/pain/calibration
```

CI guard: `TestCalibration_DefaultPolicyReproducesGolden` (`cmd/vdr-calibrate`)
fails if the locked triple no longer reproduces the consensus, if agreement
collapses, if a golden vector is left unadjudicated, or if any residual error
under-calls severity.

## The quadrant and probe panel round (campaign Phase B, U6)

Date: 2026-09-10. Status: labeled and adjudicated; the refit over the merged
set (G1-G90 + G125-G128) is the campaign's U7 and is recorded separately when
it runs. The probe set never joins the fit.

Two sets from the refinement campaign (stages U5 and U6;
walkthrough record F10 queue): `quadrant_vectors.json` (G125-G128, the four
under-sampled quadrants — these join the main fit at U7) and
`probe_vectors.json` (G129-G135, walkthrough decision-evidence shapes — RT1
vector-only, the RT4 misconfiguration-port pair, the F2.9
severe-on-discounted-asset shape, the F9 detectability pair, and the F5.4
unevidenced offset-built N5). The probe set's committed scalars for G129 and
G130 record the CONFIRMED RT1/RT4 defects honestly (both near zero). The two
fixes, the vector-only base fix and the misconfiguration port fix, merged on 2026-09-14; the probe vectors were not
regenerated after them.

Panel (same 4-lens blind process and the same assessor disclosure as the main
record: AI persona lenses, not humans; sheets `quadrant_labeling_sheet.md` +
`probe_labeling_sheet.md`, labels `quadrant_ratings.json` +
`probe_ratings.json`): Fleiss kappa 0.729 (substantial) on the probe set,
0.293 (fair) on the quadrant set — the quadrant number is an n=4 set carrying
two 2-2 ties, and the merged-set kappa at U7 is the figure the acceptance bar
reads. Unanimous rows: G128 narrow, G129 debilitating, G130 debilitating,
G132 narrow, G135 debilitating; G127 disruptive (3-1), G133 disruptive (4-0),
G134 disruptive (3-1).

Adjudication (owner: Austen Summers, 2026-09-10,
`quadrant_adjudication.json` + `probe_adjudication.json`):

| ID | finding | split | ruling | rationale |
|---|---|---|---|---|
| G125 | authenticated export IDOR returns other tenants' full report archives | 2 disruptive / 2 debilitating | debilitating | the archive sensitivity is pinned as authored (every customer's complete federal assessment data); a full-store cross-tenant read of maximal-sensitivity data is not held a word below G126 by an account barrier alone |
| G126 | tenant-admin console query returns other tenants' rows (self-signup, PR:H) | 2 disruptive / 2 debilitating | debilitating | self-signup makes the "high privilege" free to any attacker, so this is an unauthenticated cross-tenant read of the federal store in practice |
| G131 | trust (passwordless) auth on the federal store, no listening port reported | 2 disruptive / 2 debilitating | disruptive | severity tracks demonstrated reachability; the pair stays ordered (G130 above G131) and the misconfiguration port fix treats reachability evidence as additive |

What the labels resolved (the registered walkthrough questions):

- **Quadrants (c) and (d) vindicated**: G127 disruptive and G128 narrow both
  match the pipeline at the locked triple — no under-call.
- **Quadrants (a) and (b) confirmed as under-calls**: G125 (normalized 0.519)
  and G126 (0.368) both carry consensus debilitating below the 0.6678 cut;
  G126 is an under-call at the locked triple whichever way its tie had gone.
- **A label-vs-scalar ordering conflict no monotone triple can resolve**:
  G126 (0.368, debilitating) sits BELOW G127 (0.472, disruptive) in scalar but
  above it in label. Thresholds alone cannot fit the quadrant labels; per the
  stage-2 rule the U7 refit is expected to fail and mandate the
  base-independent impact term (stage 2). Recorded here as evidence, not
  outcome — U7 runs the mechanical zero-under-call search and records the
  formal verdict.
- **F2.9 / the discount-floor question, checked and declined**: G132 unanimous narrow matches the
  pipeline's word — the discount-side floor is not built; the panel vindicates
  the flat-discount result for a severe finding on a genuinely low-value,
  segmented asset.
- **F9 detectability: no consensus separation**: G133 and G134 both land
  disruptive (one mission-owner narrow on the hidden member). Reopen trigger 4
  does not fire; the "considered — carried by adjacent factors" classification
  stands on panel evidence.
- **F5.4 unevidenced offset-built N5 vindicated**: G135 unanimous debilitating
  matches the pipeline's top word with zero exploit evidence;
  `capUnevidencedN5` is NOT ported into the pain path, and the legacy-path
  asymmetry stands disclosed.
- **RT1/RT4 fix targets set**: the vector-only base fix must carry G129 to debilitating
  and the misconfiguration port fix must carry G130 to debilitating with G131 remaining
  disruptive (reachability evidence additive, port 0 treated as no port).

The standing pre-GA human label validation covers these sets exactly
as it covers the golden, exposure, and non-host sets.

## The U7 constrained refit: FIT BREAKS (campaign Phase B, U7)

Date: 2026-09-10. Status: verdict recorded; the thresholds DO NOT move. The
locked triple {0.1438, 0.4047, 0.6678} stays in force until the stage-2
base-independent impact term (U8) is designed, calibrated, and re-locked.

Mechanics: `fit -set merged -constrained` runs the U7 zero-under-call
constrained search (`fitBestConstrained`) over the merged set — the 90 locked
golden vectors plus the four labeled quadrant vectors (94 findings). The
carried acceptance bar (unchanged, not scaled): zero under-calls, at most 12
exact mismatches, ordinal loss at most 14, LOOCV no worse than training.

Result: **no compliant triple exists.** The constrained optimum is
{0.1438, 0.3673, 0.3673} — the debilitating cut must fall to 0.3673 to avoid
under-calling G126 (normalized 0.368, adjudicated debilitating), which
collapses the disruptive band onto the debilitating band and flips 36
previously-matched vectors (25 golden disruptive rows, G33/G50 golden narrow
rows, and quadrant G127) into over-calls:

- misclassified 36 > 12; ordinal loss 39 > 14; LOOCV 59.6% < training 61.7%.

The structural cause is the label-vs-scalar ordering conflict recorded in the
U6 section: G126 (0.368, debilitating) sits below G127 (0.472, disruptive)
and below twenty-five disruptive-consensus golden vectors in scalar. No
monotone 1-D cut can express "a cross-tenant read of the federal store is
catastrophic regardless of its CVSS-built scalar" — that is impact
information the offset stack does not carry, which is precisely the
stage-2 trigger.

Per the campaign rule for stage U7: the labels are NOT
revisited to force a fit, the tolerances are NOT widened, and the outcome
hands off to U8 — the equation gains a base-independent impact term, the
calibration reopens, and the thresholds re-lock only after that term is
calibrated (fence treatment; scores move only at the re-lock rollout).

Reproduce:

```
go run ./cmd/vdr-calibrate fit -set merged -constrained -out ./internal/scoring/pain/calibration
```

## The U8 base-independent cross-tenant impact term (campaign Phase B, U8)

Date: 2026-09-10. Status: locked. This is the stage-2 mechanism the U7
verdict mandated. **It supersedes the top-of-file Result table**: the
locked triple, the denominator, and `DefaultPolicy` in `policy.go` all
reflect the values recorded here, not the {0.1438, 0.4047, 0.6678} at 16.0
recorded above (that table is left as the historical record of the
2026-08-20 lock and is not rewritten in place, per this file's own
append-only convention).

U8 reuses the merged 94-vector label set from U6/U7 (`golden_ratings.json`
+ `adjudication.json`, now carrying the quadrant labels merged in) and runs
no new panel session — the assessor-disclosure paragraph near the top of
this file (four AI-persona lenses, not humans, adjudication by the
accountable scoring owner) applies unchanged to every label cited below.

### Why: the gap U7 found

U7 proved the label-vs-scalar ordering conflict is structural, not a
tolerance problem: G126 (a cross-tenant admin-console read of the federal
store, self-signup PR:H, normalized 0.368, adjudicated debilitating) sits
below G127 (disruptive, 0.472) and twenty-five disruptive-consensus golden
vectors in raw scalar. No monotone 1-D cut over the CVSS-built offset stack
can express "a demonstrated cross-tenant read of maximal-sensitivity
entrusted data is catastrophic regardless of what its CVSS-built scalar
computes to" — that is impact information the offset stack does not carry.
Per the stage-2 rule (labels not revisited, tolerances not
widened), the equation gains a base-independent additive impact term.

### Design considered and rejected

An asset-attribute / CVSS-inference approach (seed the term off
Confidentiality:High plus an asset "entrusted-data" flag, mirroring how
ExposureImpact/MisconfigImpact infer from CVSS shape) was considered and
rejected at design time: `C:H` cannot distinguish a same-tenant
confidentiality breach from a cross-tenant one — that inability is exactly
the blind spot U7 exposed, so basing the new term on the same signal that
could not see the problem would not fix it. The term instead gates on a
declared fact, following the `finding_class` precedent that the non-host work set for
`MisconfigImpact`.

### The term (`calculator.CrossTenantDataAccessImpact`)

A flat, post-round, base-independent additive term (same shape as
ExposureImpact/MisconfigImpact: it sits outside `ScaleRoleOffset`, so it
lifts a finding by a fixed amount regardless of the underlying CVSS seed,
scoring a demonstrated access FACT rather than the asset's role). Gate,
both required:

- the stored `finding_class` column is exactly `cross_tenant_access`
  (declared by the ingest source and normalized against the v1 allowlist,
  the same mechanism as `misconfiguration` — no inference from CVSS
  metrics, CVE identifiers, asset names, or finding prose); and
- the finding's WINNING classification (the same resolution Round 1 and
  `PublicDataExposureOffset` both use) carries a High confidentiality
  requirement — the ratified FIPS-199 attribute, not a classification-name
  match.

Mutually exclusive with `MisconfigImpact`/`PublicDataExposureOffset` BY
CONSTRUCTION: `finding_class` is a single stored value, so a finding
declared `cross_tenant_access` is never also declared `misconfiguration`.
Ingest-declared only, matching the misconfiguration-class parity rule: in
v1 only the generic/API ingest path can declare the class; the scanner
parsers (inspector, qualys, nessus) declare nothing. An analyst-edit
surface for reclassifying a finding into this class post-ingest is
deferred, not built this round (see Deferred below).

### The magnitude sweep and the co-derived denominator

New harness subcommand `vdr-calibrate magnitude-sweep` co-varies the term
magnitude T and the denominator (`pain.MaxImpactScalar = 16.0 + T`, since a
term that can stack on the CVSS-10-saturated maximum raises the realizable
maximum by exactly T) and grades each candidate by the U7 zero-under-call
constrained fit against the carried bar (mismatch ≤ 12, ordinal ≤ 14, LOOCV
≥ training):

| T | denom | under | mismatch | ordinal | LOOCV | train | pass |
|---|---|---|---|---|---|---|---|
| 1.00 | 17.00 | 0 | 33 | 34 | – | 0.649 | fail |
| 1.50 | 17.50 | 0 | 29 | 30 | – | 0.691 | fail |
| 2.00 | 18.00 | 0 | 25 | 25 | – | 0.734 | fail |
| 2.50 | 18.50 | 0 | 23 | 23 | – | 0.755 | fail |
| 3.00 | 19.00 | 0 | 19 | 19 | – | 0.798 | fail |
| 3.50 | 19.50 | 0 | 15 | 15 | – | 0.840 | fail |
| 3.75 | 19.75 | 0 | 13 | 13 | – | 0.862 | fail |
| 4.00–4.75 | 20.00–20.75 | 0 | 10 | 10 | 0.883 | 0.894 | fail (LOOCV < train) |
| **5.00** | **21.00** | **0** | **10** | **10** | **0.894** | **0.894** | **PASS** |
| 5.25–8.00 | 21.25–24.00 | 0 | 10 | 10 | 0.894 | 0.894 | PASS |

Term-carrying vectors (the ConfReq-High gate fires on these two only): G125
(base adjusted 8.30, consensus debilitating) and G126 (base adjusted 5.88,
consensus debilitating).

Passing plateau: 5.00–8.00. Selection rule is the smallest passing T (least
distortion): **T = 5.00 locked**. Below the plateau, T=4.00–4.75 already
meet the mismatch/ordinal bar (10/10) but fail LOOCV — a held-out
debilitating quadrant vector is misclassified by the leave-one-out refit
until T reaches 5.0, where LOOCV equals training. This is the bar's LOOCV
clause doing its job: it rejects a magnitude whose fit does not generalize
even though its training loss looks acceptable.

### Result

| quantity | value |
|---|---|
| `CrossTenantDataAccessImpact` (T) | **5.0** |
| `pain.MaxImpactScalar` (denominator) | **21.0** (= 16.0 + 5.0) |
| Narrow | **0.1095** normalized (2.30 Adjusted) |
| Disruptive | **0.3083** normalized (6.47 Adjusted; the tool's displayed 6.48 comes from the unrounded threshold) |
| Debilitating | **0.4924** normalized (10.34 Adjusted) |
| `CalibrationPending` | `false` (unchanged) |

The narrow and disruptive cuts land within rounding of the pre-U8 lock
(2.30 / 6.47 → 2.30 / 6.48); only the debilitating cut moved (10.69 →
10.34), because the term lifted only G125/G126 — no other golden, exposure,
or non-host vector carries the class, so only the debilitating boundary had
to shift, and it dropped just enough to catch G126's lifted 10.88 while
staying above the disruptive-consensus golden band.

Fit numbers (`vdr-calibrate fit -set golden -constrained` over the merged
94-vector set): Fleiss kappa **0.874** (almost perfect; down from 0.897 at
n=90 — the four lower-agreement quadrant vectors joined, still well above
the 0.70 guard). Fitted triple equals the locked triple (constrained
optimum, zero flips). Every threshold's identifiable interval has width
0.0000 — each cut is point-identified on this set. **Exact match 84/94
(89.4%)** — the maximum achievable by any monotone triple on these labels.
**Ordinal loss 10, misclassified 10, under-calls 0. LOOCV 89.4% (equal to
training — not overfit). VERDICT: FIT HOLDS.**

The 10 residuals are the SAME ten one-band over-calls as the pre-U8 golden
calibration (G11, G14, G19, G20, G36, G57, G75, G77, G78, G81 — the
low-severity findings the panel separates by finding TYPE, which no
monotone cut can express; see "Residual conflicts" above). All four
quadrant vectors fit exactly at the new lock:

| ID | Adjusted | normalized (÷21) | predicted | consensus |
|---|---|---|---|---|
| G125 | 13.30 | 0.6333 | debilitating | debilitating ✓ |
| G126 | 10.88 | 0.5181 | debilitating | debilitating ✓ |
| G127 | 7.55 | 0.3595 | disruptive | disruptive ✓ |
| G128 | 3.94 | 0.1876 | narrow | narrow ✓ |

The U7 label-vs-scalar ordering conflict is resolved by the term lifting
G125/G126 above the debilitating cut, not by widened tolerances or
revisited labels — the conflict G127/G128 posed is closed by the pipeline
computing the right word for them without any threshold change.

### The 124-vector adjusted-reproduction proof

All four committed sets (`golden_vectors.json` 90, `exposure_vectors.json`
12, `non_host_vectors.json` 22 — 124 pre-existing vectors — plus the
`probe_vectors.json` set) were regenerated through the real pipeline at the
new lock and diffed against the pre-task snapshot. Result: **zero adjusted
mismatches across all 124.** Git-line diff confirms the same: the only
`adjusted` lines that changed anywhere are the four NEW `golden_vectors.json`
additions (G125-G128); no G01-G90, exposure, non-host, or probe `adjusted`
line moved. Raising `MaxImpactScalar` to 21.0 clamped nothing (every
misconfig/public-data/cross-tenant term tops out well under 16.0), so no
pre-existing scalar was affected by the wider ceiling either. The term is
provably inert on every vector that does not declare the class: G125 and
G126 rise by exactly T (5.0000); G127 and G128 are unchanged.

### Exposure validation set: one new tolerated over-call (G96)

`exposure_vectors.json` gained one over-call, G96 (disruptive → debilitating),
as a direct consequence of the debilitating cut dropping from 10.69 to 10.34
Adjusted units to catch G126. This is the fail-safe direction (over-call,
never under-call) and is not under the sweep's control — the selection rule
is smallest-passing-T against the golden-set bar, and the exposure set is a
validation set the rule does not optimize against. A larger T within the
passing plateau (e.g. 8.0) would raise the debilitating cut back toward
10.69 and avoid the G96 residual, but T=5.0 stands per the least-distortion
rule. The exposure acceptance test now pins this residual explicitly so it
cannot silently regress into an under-call.

### Envelope widening: ConfReq is now hashed (closes a silent-flip gap)

`internal/service/calibration_envelope.go`'s `CalibratedEnvelopeChecksum`
covered per-classification offset magnitude but not `ConfReq` — the same
guard gap `PublicDataExposureOffset`'s ConfReq-High gate already had (the
"a guard is only as wide as what it hashes" class). Since this
term's gate reads the identical attribute, a tenant edit to a
classification's `ConfReq` could silently change whether the term fires on
recalc without tripping the envelope guard that is supposed to hard-stop an
uncalibrated re-score. Fixed as part of this lock: the classification line
now carries `confreq=<value>` alongside the offset, and a new fixed line
hashes the term's own identity, magnitude, and gate
(`term|cross_tenant_data_access|5.0000|gate=finding_class=cross_tenant_access,conf_req=high`).
`IntegReq`/`AvailReq` stay excluded — no calibrated term reads them.
`CalibratedEnvelopeChecksum` was re-pinned to the checksum of the new, wider
serialization of the unchanged `FedRAMP20xDefaults` (the default tenant's
live scalars are unaffected by the widening itself). The term line is not
tenant-editable, so there is nothing for it to diverge from at runtime —
it exists in the hash so that a FUTURE edit to the magnitude or gate
constants is caught automatically rather than relying on someone to
remember to widen this file by hand.

### Gate-description coupling check

The parked U8-review finding that the hashed gate description had no
mechanical link to the actual gate logic is now closed. The line's gate
segment is no longer spelled in the service package: it is the calculator
package's `CrossTenantGateDescriptor` (internal/scoring/calculator/
crosstenant.go — the same file as the gate itself and the
`IsCrossTenantAccessFindingClass` mapping production's RoundContext build
consumes). Two coupling tests pin that descriptor to the gate's ACTUAL
firing behavior by deriving it from observed firings — the ConfReq half
swept through the gate over every security-requirement level, the class
half through the mapping, plus the flag-requirement control —
(`TestCrossTenantGateDescriptor_MatchesBehavior` in the calculator
package; `TestCrossTenantTermLine_GateMatchesObservedBehavior` next to the
envelope line, via the exported runner). A gate-logic change (a second
armed class, a different ConfReq threshold, a dropped flag requirement)
fails those tests until the descriptor is updated deliberately, and the
deliberate update flows into the hashed line and re-trips the pinned
`CalibratedEnvelopeChecksum` — i.e. this section's reopen conditions above
are now enforced mechanically, not by review discipline alone. The line's
text itself is unchanged by this coupling (`5.0000`,
`gate=finding_class=cross_tenant_access,conf_req=high`), so no re-pin or
re-run happened.

### Production-inertness disclosure

No production ingest source declares `finding_class = 'cross_tenant_access'`
today (same v1 gap as `misconfiguration`), so **the term itself moves no
live score at rollout.** What DOES move scores at rollout is the re-lock
itself: `MaxImpactScalar` moved 16.0 → 21.0 and all three word cuts moved
with it, so every pain-mode tenant's next recalculation re-normalizes its
existing findings against the new denominator and thresholds, which can
shift a finding's word even though it never carries the new term. As with
the deploy notes above, a plain recalc does not recompute
`mitigation_due_date` for standing findings, so a word-shifting recalc on a
live pain tenant must be paired with a due-date recompute (the scoring-mode
cutover mechanism, or a one-shot out-of-band recompute); today only dev
Client0 runs pain mode. The term activates only once a source (a pentest
finding, a manual/API import) declares the class on an ingested finding.

### Deferred (exemplar/demand-gated)

Not built this round, each with why:

- **A graded magnitude ladder** (mirroring the severity-tiered
  ExposureImpact/MisconfigImpact ladders). No exemplar in the golden or
  quadrant sets forces a graded scale for cross-tenant access beyond the
  flat T=5.0 — every labeled cross-tenant vector is a debilitating
  exemplar. A graded ladder needs its own exemplar set before it can claim
  a calibrated shape, the same boundary the non-host work documented for the
  federal-data-store misconfiguration shape.
- **A dedicated entrusted-data asset attribute.** Considered and rejected
  at design (see "Design considered and rejected" above) as the term's
  primary gate because CVSS `C:H` cannot carry the cross-tenant distinction;
  a dedicated attribute remains a candidate for a future graded-ladder
  design, not for this flat term.
- **An analyst-edit surface** for reclassifying a finding into
  `cross_tenant_access` post-ingest (today only the generic/API ingest path
  can declare the class at intake). Ticketed as a follow-up, not built this
  round.

### Reopen conditions for this section

Re-run this calibration if any of these change: the
`CrossTenantDataAccessImpact` magnitude; the gate conditions (the
`finding_class = 'cross_tenant_access'` allowlist value or the exact-match
gate, or the ConfReq-High classification gate); `pain.MaxImpactScalar`
itself; or anything in the main record's reopen list. The standing pre-GA
human label validation covers this set exactly as it covers the
golden, exposure, non-host, and quadrant/probe sets: until it lands,
present this as an internally consistent calibration, not externally
validated ground truth.

### Quadrant data files: disposition

`quadrant_ratings.json`, `quadrant_adjudication.json`,
`quadrant_vectors.json`, `quadrant_labeling_sheet.md`, and
`quadrant_labels.template.json` are now fully merged into
`golden_ratings.json`/`adjudication.json`/`golden_vectors.json` and read by
nothing in code. They are kept in place, unmodified, as the original
committed provenance artifacts the U6 section above cites by name — this
file's sections are append-only history, and deleting them would orphan
those citations for no benefit (they cost nothing left in place).

### Reproduce

```
go run ./cmd/vdr-calibrate magnitude-sweep -out ./internal/scoring/pain/calibration
go run ./cmd/vdr-calibrate generate -set golden   -out ./internal/scoring/pain/calibration
go run ./cmd/vdr-calibrate generate -set exposure  -out ./internal/scoring/pain/calibration
go run ./cmd/vdr-calibrate generate -set non_host  -out ./internal/scoring/pain/calibration
go run ./cmd/vdr-calibrate generate -set probe      -out ./internal/scoring/pain/calibration
go run ./cmd/vdr-calibrate fit -set golden -constrained -out ./internal/scoring/pain/calibration
```

CI guards: `TestCalibration_DefaultPolicyReproducesGolden` (now asserting
the 94-vector fit and the G125-G128 words),
`TestCalibration_PreExistingVectorsAdjustedUnchanged` (the 124-vector
reproduction regression plus the G125/G126 term-delta), and the exposure
acceptance test (now 1/1 pinning the G96 tolerated over-call).

### Envelope widening: profile-scoped guard inputs, and per-signal Confidence is now hashed

Two changes touched the envelope guard; both widen what the guard
sees without touching any calibrated magnitude, so neither re-ran the
calibration.

**Profile-scoped guard inputs (walkthrough F2.6 + F3.9, defect A + B).**
The offset tables are per-risk-profile (`UNIQUE (risk_profile_id, name)`,
so identical names in two profiles are legal rows), but the recalc's
`applyAdjustedCVSSPipeline`, the group rater, and the cutover's envelope
check all loaded classifications and exposure tiers with an empty filter —
the tenant-wide union. An assignment pointing at an inactive profile's row
therefore contributed that row's offset to the ACTIVE profile's scoring,
and the envelope guard received rows the calibration never saw. Fixed by
loading `risk_profile_id = <active profile>` at all three sites. The guard
side hardened too: the descriptor maps are now keyed by profile-scoped
identity, not bare names — a single-scope input (the calibrated seed
itself, and every call site since the scoped loads) normalizes onto one
token so the comparison stays name-based, while a multi-profile input
refuses normalization (same-named rows can no longer collapse last-wins)
and emits an explicit operator-facing `rows span N risk profiles` delta on
top of the per-row diffs.

**Per-signal Confidence hashed (walkthrough F4).** The signal and proximate
canonical lines now carry `conf=<grade>`, and the descriptor strings carry
`confidence=<grade>`, for ENABLED signals only (a disabled signal
contributes nothing under any discount setting). `Confidence` gates the
runner's per-signal discount (`LowConfidenceDiscount` halves the offset of
a LOW-graded signal when `ConfidenceDiscountEnabled` is on), so a grade
flip — high to low halves an inflating offset — changes the effective
offset with no offset edit. The gap was unreachable today (discounting is
off in production, and the flag itself is hashed), but a guard is
only as wide as what it hashes: once discounting is calibrated
on, the flip would have been invisible to this guard.

**Re-pin.** `CalibratedEnvelopeChecksum` moved from
`40bb8d35bbbc7741110d7372bc088c1ccce478009572a0d55f4b4cabeab15b57` to
`456e0ee3f310ee6f87f05a9b611632e8c1b49c803ed1ae7fba14ca39aacaa743`. This
widened the fence only: confidence discounting stays off in production
(by a recorded decision), so the grade cannot affect any finding's offset outcome today and
the golden vectors are byte-identical — the fence is widened now so the
flip cannot go unseen once discounting is calibrated on. Same reopen
discipline as the U8 widening above: any FUTURE default change to a
confidence grade re-trips
`TestCalibrationEnvelope_DefaultsMatchPinnedChecksum` and reopens the
calibration question deliberately.

Adjacent (out of this lock's PR scope, tracked as a follow-up): the
classification-suggestion approve path resolves a classification by name
via `AssetClassificationRepository.GetByName` with NO profile filter, so it
can resolve an inactive profile's same-named row — the same
family as defect A, surfaced while implementing the envelope widening.
