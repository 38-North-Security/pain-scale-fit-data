# Factor dossier: Reachability (VER-EVA-EFA factor 2)

Classification: **calibrated | justified** (mixed, by layer)

| Layer | Classification |
|---|---|
| Exposure-tier offset magnitudes (+0.75 .. -1.5) | **justified** (author judgment; ordinal rationale, magnitudes underived) |
| ExposureImpact term magnitudes (9.0 / 5.0 / 2.0 / 0) | **calibrated** (exposure vector set, locked 2026-08-21) |
| Deadline-column placement (IRV / NIRV) | **justified** (direct implementation of the published FedRAMP matrix; primary-source verified) |
| Word thresholds the offsets feed into | **calibrated** (see the criticality dossier; shared layer) |

## Definition

FedRAMP 2026 Consolidated Rules, two rules apply:

- VER-EVA-EFA (SHOULD): providers "SHOULD consider at least the following factors
  when considering the context of the cloud service offering to evaluate detected
  vulnerabilities"; the second named factor is **Reachability**.
- VER-EVA-EIR (MUST): providers "MUST evaluate detected vulnerabilities, considering
  the context of the cloud service offering, to determine if they are
  internet-reachable vulnerabilities."

VER's operational reading: reachability is represented twice, at different
granularities, in different lanes.

1. **Four exposure tiers** on the asset (not a binary flag):
   Public-Unauthenticated, Public-Authenticated, Internal-Routable,
   Restricted-Segmented. These contribute a bounded Round-2 offset in the
   impact-word lane.
2. **A per-finding internet-reachable boolean** (the VER-EVA-EIR determination),
   explicit from the scanner when available, otherwise inferred from the asset's
   tier. This boolean selects the **column** of the FedRAMP remediation-timeframe
   matrix, so its primary effect is on the deadline, not the displayed severity.

The primary residence of reachability is deliberately the deadline lane. FedRAMP's
remediation matrix keys the deadline off (N-rating, exploit category), and the
exploit category is where internet reachability enters (IRV vs NIRV). Giving the
boolean a large word-lane effect as well would count the same fact in both axes of
the matrix. The bounded tier offset is the designed, limited exception; see
Orthogonality.

## Data source

- **Exposure tiers**: operator-assigned per asset or asset group; a direct asset
  assignment overrides group assignments (`ResolveAssetExposureTierOffset`,
  `internal/scoring/calculator/offsets.go`). Defaults seeded from
  `FedRAMP20xDefaults` (`internal/service/risk_profile_defaults.go`).
- **Finding-level internet reachability**: explicit from the scanner when the source
  reports it (AWS Inspector network-reachability findings assert an Internet Gateway
  in the scanned network path), else inferred from the asset's effective exposure
  tier: ingestion reads the tier's typed `implies_internet_reachable` column
  (`lookupExposureTier`, `internal/ingestion/processor.go`), never the tier name.
  Migration 000114 added the column and backfilled the tiers that existed then, by
  name: Public-Unauthenticated and Public-Authenticated to true, Internal-Routable and
  Restricted-Segmented to false. A new tenant gets the same four values from the
  seeded defaults (`FedRAMP20xDefaults`, `internal/service/risk_profile_defaults.go`).
  A NULL column or no tier yields nil (no inference).
- **Observed vs inferred provenance**: `ReachabilityObserved` on the round context
  (`internal/scoring/calculator/rounds.go`) records whether the scanner asserted the
  reachability or the tier implied it. The ExposureImpact term fires only on
  observed reachability (the refinement, landed), because its calibration
  labeled scanner-observed findings only.
- **Freshness**: tiers change on operator action; findings re-score on ingest,
  entity changes, and the nightly recalculation.

## Formula

**Round 2 offsets** (shipped defaults, `FedRAMP20xDefaults`):

| Tier | Offset |
|---|---|
| Public-Unauthenticated | +0.75 |
| Public-Authenticated | 0.0 |
| Internal-Routable | -0.75 |
| Restricted-Segmented | -1.5 |

Under `scoring_mode='pain'` the positive offset severity-scales (`ScaleRoleOffset`,
same asymmetric rule as Round 1: positives scale by effective severity / 10,
discounts apply flat); on the `adjusted_cvss` path all apply flat.

**Deadline column selection** (`ClassifyExploitCategory`,
`internal/deadline/matrix.go`): not exploitable maps to NLEV regardless of
reachability; exploitable and internet-reachable maps to LEV_IRV (shortest
windows); exploitable and not reachable maps to LEV_NIRV. The matrix (source:
FedRAMP rule VDR-TFR-PVR, verified and cited in `internal/deadline/matrix.go`):

| N | LEV+IRV | LEV+NIRV | NLEV |
|---|---|---|---|
| N5 | 2 d | 4 d | 16 d |
| N4 | 4 d | 8 d | 64 d |
| N3 | 16 d | 32 d | 128 d |
| N2 | 48 d | 128 d | 192 d |
| N1 | 192 d | 192 d | 192 d |

An unmapped (rating, category) combination fails to the **strictest** window in the
matrix, computed from the cells so it cannot drift, with an operator alert
(`LookupRemediationTimeframeWithAlert`). This replaced an earlier 30-day fail-safe
that was laxer than every High-impact cell.

**Due-date binding amendments (deadline lane, cross-reference)**: the deadline for a
KEV-listed finding keys off the **uncredited** rating (countermeasure credit
moves the severity word, never the SLA window), and the CISA `kev_due_date` is
**binding** — the effective due date is `min(matrix date, kev_due_date)`. Both
decisions and their rationale are recorded in the exploitability dossier's
due-date binding block; reachability's role is unchanged (it still selects IRV vs NIRV
inside the matrix date before the CISA bound is applied).

**The ExposureImpact term** (`ExposureImpact`,
`internal/scoring/calculator/exposure.go`; applied as a pre-round seed in
`RoundRunner.Run`): a no-CVSS network-reachability finding seeds the scalar with a
severity-derived term and that term becomes the finding's effective severity for
the role-offset scaling. Magnitudes: critical/high 9.0, medium 5.0, low 2.0,
info/unknown 0. Five gates, all required: pain mode; no stored CVSS (`HasCVSS`
false AND base 0); finding-level internet reachability; **scanner-observed**
reachability (`ReachabilityObserved`); a scanner-reported open port
(`FindingPort` non-nil). Inert for `adjusted_cvss` tenants and every CVSS-scored
finding.

Composition note (whole-equation review, 2026-09-10, accepted-with-note): for a
seeded exposure finding on a Public-Unauthenticated asset, the seed and the
Round-2 tier offset both encode internet exposure — a bounded same-axis stack.
The exposure calibration's vectors carried asset tiers — 10 of the 12 sit on
Public-Unauthenticated assets (verified against `exposure_vectors.json`,
2026-09-10) — so the stacked shape was the dominant fitted case, priced by the
fit rather than additive drift; the next panel round re-confirms with a
public-authenticated exemplar (registered on the refit ticket).

**Evidence role on the adjusted_cvss path**: `capUnevidencedN5`
(`internal/scoring/calculator/nrating.go`) accepts scanner-observed internet
reachability as one of the three evidence classes that permit an offset-built N5
to stand. Tier-inferred reachability is explicitly not evidence there.

## Derivation

**Tier offsets: judgment.** The four-tier ordering is standard network-security
reasoning: unauthenticated public exposure inflates, authentication neutralizes
the inflation, internal-only discounts, segmentation discounts most. The specific
magnitudes (+0.75, 0.0, -0.75, -1.5) have no derivation beyond that ordinal shape
and symmetry around zero with a double-weight bottom step. Alternatives
considered: a binary internet-facing flag (rejected as lossy; it cannot separate
an authenticated public app from an open port, or an internal service from a
segmented one). Falsifiable check: the golden vector set varies tier across
scenarios, so a badly wrong magnitude degrades the locked fit; that is an indirect
combination check, not a per-value validation. The offset-magnitude provenance
memo covering these values is this ordinal rationale: by decision (as
recorded in the dossier README's "Offset-magnitude grounding decision") the tier
magnitudes stay **justified**, no fitting campaign is owed, and the README states
what would reopen them. Reopen/guard:
any tier-offset edit reopens the word-threshold calibration and trips the
envelope checksum on pain-mode tenants.

**ExposureImpact magnitudes: calibrated.** Twelve exposure vectors (G91-G102,
Inspector-shaped no-CVSS reachability findings) were blind-labeled by the same
four-lens panel process (Fleiss kappa 0.944, no ties). Against the pre-fix scalars
(structurally near zero) the best monotone triple achieved 3/12, which under the
review rule mandated a mechanism change rather than a threshold move. The owner
selected the base-independent term over a CVSS-substitute base. At the locked
word-threshold triple the term classifies all 12 vectors exactly, with the three
negative controls (intended HTTPS, redirect listener, internal-only SSH) staying
minimal, and the original 90 golden scalars byte-identical. A CI guard
(`TestCalibration_ExposureSetReproducesAtLockedTriple`, `cmd/vdr-calibrate`) pins
the magnitudes, scalars, exact fit, and no-under-call direction. Reopen
conditions: any magnitude, any gating condition, or anything in the main record's
reopen list. Full record: `internal/scoring/pain/calibration/CALIBRATION.md`. The
same AI-panel disclosure as the main calibration applies.

**Deadline-column placement: justified by direct implementation.** The
(N, exploit category) matrix and the IRV/NIRV column split are FedRAMP's published
construction, not VER's. The cells were primary-source verified against rule
VDR-TFR-PVR, replacing an earlier author-derived matrix that varied by
system impact and, for Low systems, gave windows longer than FedRAMP's. Nothing in
this layer is calibrated because nothing in it is VER's to fit.

## Orthogonality

- **Tier offset vs deadline column**: the one real overlap in this factor, and it
  is designed and bounded. A Public-Unauthenticated asset both takes +0.75 in the
  word lane and (absent an explicit value) infers internet-reachable, selecting
  the shorter deadline column. The two effects answer different questions: the
  offset says exposure makes the *consequence* somewhat worse (bounded at +0.75,
  severity-scaled under pain, at most one word band in practice); the column says
  exposure makes remediation more *urgent* (FedRAMP's own construction). The
  large effect deliberately lives only in the deadline lane. Whether the word
  lane should carry more of it is an open design question, disclosed below, and
  not resolved by this dossier.
- **Tier offset vs classification offset (Round 1)**: network position vs asset
  value; independent operator inputs, independent rounds, no shared evidence.
- **ExposureImpact vs the tier offset**: the term replaces a missing CVSS base for
  one narrow class; the tier offset then applies on top of it exactly as it does
  on a real base (the term becomes the effective severity for scaling). Same
  relationship as base-and-offset, not a double count of the same signal.
- **ExposureImpact vs MisconfigImpact** (`internal/scoring/calculator/misconfig.go`):
  mutually exclusive by construction. The port gate routes scanner-reported
  network findings to ExposureImpact; the declared-misconfiguration seed requires
  no reported port.
- **Reachability vs exploitability in the deadline lane**: reachability only
  selects between IRV and NIRV *within* the exploitable branch; a non-exploitable
  finding lands in NLEV regardless of reachability. No double count; the two
  booleans are the two axes FedRAMP defines.
- **Reachability vs the incident rules**: internet-reachable likely-exploitable
  N4/N5 findings are classified as incidents (`incident_classification` handler,
  VER-TFR-IRI). That is a downstream consumer of the same boolean, not a second
  scoring effect.

## Composition

- **Lanes**: both, by design and with different weights. Round 2 (impact-word
  lane): bounded offset. Deadline lane: column selection, the factor's primary
  effect. Pre-round seed (pain only): the ExposureImpact term for the no-CVSS
  reachability class.
- **Can move**: the deadline by a factor of up to 16x within a rating row (N4 NLEV
  64 d vs IRV 4 d); the word by at most one band via the bounded offset; a
  structurally-zero reachability finding up into calibrated bands via the term.
- **Cannot move**: the N-rating past the word thresholds on its own (the +0.75
  maximum cannot cross more than one cut); the KEV floor; the breadth ceiling.
- **Score-moving vs inert**: tier offsets are score-moving on both paths. The
  ExposureImpact term is score-moving only under pain (today only dev tenants run
  pain). The deadline column is live for all tenants.

## Code alignment (checked 2026-09-09)

Verified against the live tree on 2026-09-09:

- `internal/service/risk_profile_defaults.go`, `FedRAMP20xDefaults`: the four
  tiers and offsets as tabled.
- `internal/scoring/calculator/offsets.go`: `ResolveAssetExposureTierOffset`
  (asset overrides group).
- `internal/scoring/calculator/rounds.go`: Round-2 application through
  `roleOffset`; the five-gate ExposureImpact seed in `Run` (pain mode, `!HasCVSS`,
  base 0, `FindingInternetReachable`, `ReachabilityObserved`, `FindingPort` non-nil);
  the `RoundContext` provenance fields.
- `internal/scoring/calculator/exposure.go`: `ExposureImpact` magnitudes 9.0 /
  5.0 / 2.0 / 0.
- `internal/deadline/matrix.go`: `ClassifyExploitCategory`, the 15-cell matrix as
  tabled, the strictest-window fail-safe (`strictestRemediationWindow`), the
  impact-agnostic design note.
- `internal/ingestion/processor.go`: `lookupExposureTier` reads the tier's
  `implies_internet_reachable` column (migration 000114 backfilled existing tiers by
  name; `internal/service/risk_profile_defaults.go` sets it on a new tenant's four
  default tiers); `internal/ingestion/inference.go` no longer holds a name-keyed
  mapping.
- `internal/scoring/calculator/nrating.go`: `capUnevidencedN5` accepting observed
  reachability as N5 evidence.
- No divergences found between these sources and this dossier's statements.

## External positioning

- **CVSS (FIRST.org, v3.1 and v4.0)**: the Attack Vector metric (Network /
  Adjacent / Local / Physical) describes the vulnerability's own access
  precondition, not the deployed asset's network position. VER **complements**
  rather than duplicates it: AV is inside the base score VER starts from; the
  exposure tier is deployment context CVSS Environmental only approximates (via
  Modified Attack Vector, which VER does not use). Divergence rationale: an
  operator-assigned tier on the asset is auditable and stable; recomputing MAV
  per finding is not how the platform's evidence flows.
- **SSVC (CERT/CC v2; CISA)**: the System Exposure decision point (open /
  controlled / small) is the closest external analogue to VER's four tiers, and
  SSVC likewise routes it to the *decision* (action priority) rather than to a
  severity re-score. VER **matches** that lane assignment: the boolean drives the
  deadline. The open question of whether reachability should also move displayed
  severity is exactly the SSVC-vs-CVSS tension, disclosed below.
- **EPSS (FIRST)**: no reachability input; EPSS scores the vulnerability
  population-wide. Orthogonal; VER agrees and keeps them separate.
- **CISA KEV / BOD 22-01**: due dates are flat per finding, no reachability axis.
  VER **diverges** by following FedRAMP's finer matrix, which is the governing
  source for this product.
- **FedRAMP VDR-TFR-PVR**: the direct source of the deadline construction; VER
  implements it verbatim (verified cells, impact-agnostic).

## Alternates considered

- **A binary internet-facing flag** instead of the four exposure tiers: evaluated
  (Derivation) and rejected as lossy — it cannot separate an authenticated public app
  from an open port, or an internal service from a segmented one.
- **A severity-mapped CVSS-substitute base** for the no-CVSS reachability class: the
  owner's explicit design fork against the base-independent `ExposureImpact` term
  (Derivation). The base-independent term won: it seeds the scalar directly
  and calibrates against the exposure-vector panel, whereas a substitute base would
  re-enter the CVSS pipeline the class has no data for.
- **CVSS Environmental Modified Attack Vector**: considered (External positioning) and
  not used — an operator-assigned tier on the asset is auditable and stable where a
  per-finding MAV recompute is not.
- **SSVC System Exposure decision point**: considered; SSVC routes exposure to the
  *decision* (action priority), and VER matches that lane assignment by driving the
  deadline column with the reachability boolean rather than re-scoring severity.
- **EPSS-only ranking** and a **learned/ML reachability model** were **not formally
  evaluated**: EPSS has no reachability input, and reachability here is operator-assigned
  tier plus scanner-observed evidence, not a modeled quantity. The shipped base-independent
  `ExposureImpact` term is the structural alternate the Phase B process already vindicated;
  the still-open structural question — whether reachability should move the displayed word
  more (SSVC-style) — is registered for a future panel round with a public-authenticated
  exemplar (Disclosed limits).

## Disclosed limits

1. **Tier offset magnitudes are judgment**, covered only indirectly by the
   calibration. By decision (dossier README) the ordinal rationale is
   their provenance record and they stay **justified**; the README names the
   reopen triggers.
2. **Open design question, deliberately unresolved here**: should reachability
   also move the displayed severity word materially (SSVC-style exposure
   weighting), or stay primarily a deadline input? Today the word-lane effect is
   the bounded +0.75/-1.5 tier offset only. Arguments exist both ways
   (analyst-facing honesty vs double-counting against the FedRAMP matrix). This
   dossier records the current placement and its rationale, not a verdict.
3. **Inference reads a typed column, not the tier name** (merged
   2026-09-10). Before that change, `InferInternetReachable` matched the four default tier
   names as strings, so a tenant that renamed a tier broke the inference to nil,
   which classifies as NLEV-if-not-exploitable or NIRV: the laxer column. Each
   tier now carries an explicit `implies_internet_reachable` column (migration
   000114), set at tier create and update and read directly by ingestion, the
   recalculation re-inference and the inference backfill; a rename no longer
   changes reachability.
4. **Unknown reachability resolves lax, by decision.** A nil internet-reachable
   determination collapses to the lax lane at every consumer (NIRV deadline
   column, no incident classification). The 2026-09-09 walkthrough ratified this
   polarity — unknown stays lax rather than fail-strict — paired with a visible
   unevaluated-reachability surface so the lax default is loud, never
   silent. An assessor reading a NIRV window should check whether it rests on an
   evaluation or on the absence of one.
5. **Reachability provenance no longer ratchets one way** (merged
   2026-09-10). Before that change, an observed internet-reachable determination was never
   demoted when the observing evidence went away: unassignment from a public tier
   did not reset it, there was no clear-override path, and attack-path records
   persisted. Unassignment now resets inferred reachability, an observed
   determination is demoted when its evidence goes, and
   `ClearReachabilityOverride` resets a finding's override so it re-derives from
   the asset's current exposure tier.
6. **Public-Authenticated is indistinguishable from untiered in the word lane**
   (both 0.0), and the public premium compresses toward zero at base 0 because
   positive offsets severity-scale. The tier's distinction is carried by the
   deadline lane and the exposure term, not the word. Registered as a
   whole-equation review input (word-lane vs deadline-lane reachability
   weighting).
7. **Tier-inferred reachability still selects the deadline column.** The
   observed-only gate protects the calibrated ExposureImpact term, not the
   deadline path; the deadline boolean may rest on an inference, which VER-EVA-EIR
   permits (an evaluation, not necessarily an observation) but an assessor should
   know.
8. **The exposure calibration covers Inspector-shaped findings only** (no-CVSS,
   ported, observed). Other no-CVSS classes were deliberately excluded and either
   have their own calibration section (misconfigurations) or rate by base and
   offsets alone.
9. The same AI-persona panel disclosure as the main calibration applies to the
   exposure vector set (human validation pending).

## Classification justification

Mixed. The ExposureImpact term is **calibrated**: labeled set, mandated-mechanism
rule, exact fit at the locked triple, CI-pinned, reopen conditions stated. The
deadline-column placement is **justified** in the strongest available sense: it
implements a published FedRAMP table verbatim, with the cells primary-source
verified and the fail-safe pointed in the strict direction. The tier offset
magnitudes are **justified** on ordinal reasoning only, are guarded against silent
change, and stay justified by decision (dossier README, with stated
reopen triggers); this dossier does not present them as calibrated.
