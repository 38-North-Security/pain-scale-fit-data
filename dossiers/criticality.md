# Factor dossier: Criticality (VER-EVA-EFA factor 1)

Classification: **calibrated | justified** (mixed, by layer)

| Layer | Classification |
|---|---|
| Word thresholds that cut the adjusted scalar | **calibrated** (golden-vector calibration; re-locked at the refinement campaign's stage U8, 2026-09-10) |
| Asymmetric severity-scaling rule for role offsets | **calibrated** (locked by the same calibration sweep; unchanged by the U8 re-lock) |
| Classification offset magnitudes (+2.5 .. -2.0) | **justified** (author judgment; several values have no rationale beyond ordinal ordering, stated plainly below) |
| CR/IR/AR values per class, and the breadth-lift ceiling mapping | **justified** (FIPS 199 reasoning, ratified table; not calibrated) |
| CR/IR/AR five-step per-axis resolution graph | **justified** (a single shared SQL rule, not calibrated; closes the offset-vs-CR/IR/AR divergence below) |

## Definition

FedRAMP 2026 Consolidated Rules, rule VER-EVA-EFA (SHOULD): providers "SHOULD consider
at least the following factors when considering the context of the cloud service
offering to evaluate detected vulnerabilities", and the first named factor is
**Criticality**. Source: fedramp.gov, 20x Vulnerability Evaluation and Reporting rules.

VER's operational reading: criticality is the value of the **asset** under the finding,
not a property of the vulnerability itself. VER anchors it in a seven-class asset
taxonomy. Each class carries two attributes that divide the work:

1. A **classification CVSS offset** that moves the finding's adjusted impact scalar
   (the severity-word lane). This is the calibrated carrier of asset value: the
   golden-vector labeling panel saw the asset class when labeling, so the panel's
   consensus labels already price asset value through this offset.
2. **CR/IR/AR** (confidentiality, integrity, availability requirements, mapped from
   FIPS 199). These feed only the multi-agency breadth-lift ceiling and never act as
   a second discount below the calibrated word.

This division is deliberate. An earlier design let CR/IR/AR hard-cap the rating, which
stacked a second asset-value discount on top of the offset the panel had already
priced. That contradicted the calibration (golden vector G49: an unauthenticated KEV
RCE on an ancillary box, panel consensus disruptive, old ceiling clamped it to N2) and
was replaced by the ceiling-limits-breadth-only rule.

## Data source

- **Classification assignments**: operators assign classes to assets and asset
  groups. At scoring time the winning offset is `max(offset)` over all assignments,
  with a direct asset assignment overriding group assignments
  (`ResolveWinningClassificationOffset`, `internal/scoring/calculator/offsets.go`).
- **Default class table**: `FedRAMP20xDefaults` in
  `internal/service/risk_profile_defaults.go`, seeded per tenant into the risk-profile
  tables (migration `000029_risk_profile_v2` onward). Tenant-editable, but under
  `scoring_mode='pain'` any edit to the offset tables trips the calibration envelope
  guard and fails recalculation closed until a re-lock.
- **CR/IR/AR**: resolved per axis (confidentiality, integrity, availability
  independently) by a five-step COALESCE rule, first non-NULL wins (see
  `internal/repository/criticalitysql/criticalitysql.go` — the single shared
  fragment all three call sites emit, so they cannot silently diverge):
  1. the asset's own override column; 2. the MAX across the asset's groups'
  override columns; 3. the classification high-water-mark over the asset's
  EFFECTIVE classification set (whole-set semantics matching
  `resolveClassificationIDs`: direct assignments if any exist, else the union
  of the asset's groups' assignments); 4. the tenant's ACTIVE risk profile's
  system FIPS 199 categorization (`vdr.risk_profiles.system_<axis>_req`); 5.
  the `moderate` fail-safe. The three call sites — the bulk per-tenant scoring
  query (`GetAssetDataForTenant`), the single-asset display path
  (`getAssetCriticality`), and the ingestion system-impact resolver
  (`ResolveAssetImpactLevel`) — all emit this fragment, so they cannot
  silently diverge. The resolved per-axis triple is reduced to a 1..5
  criticality scalar by `models.DeriveAssetCriticality`
  (`internal/models/asset_criticality.go`). This closes the resolution-graph
  divergence the offset side and the CR/IR/AR side used to carry separately
  (see Code alignment).
- **Freshness**: scores recompute on countermeasure, vulnerability, asset, and
  asset-group changes, and nightly per tenant via the `risk_analysis_calculation`
  recurring schedule. A classification change therefore reaches scores within a day
  at worst.
- **Production input-fidelity caveat (pointer)**: under pain mode the positive
  classification offset severity-scales by the finding's own effective severity / 10
  (`ScaleRoleOffset`, see Formula), so this factor's contribution rides two inputs
  whose production fidelity is weaker than documented: a bare CVSS vector with base 0
  satisfies `HasCVSS` yet zeroes the severity-scaled offset, and
  `ScannerSeverity` is the shared catalog row's first-writer value, never updated
  (a tracked finding). Both are recorded in
  `internal/scoring/pain/calibration/CALIBRATION.md`, "Production input fidelity
  (2026-09-09 walkthrough disclosures)"; until each lands, a low-fidelity severity
  input silently under-scales an otherwise-correct asset offset.

## Formula

Round 1 of the round runner (`RoundRunner.Run`,
`internal/scoring/calculator/rounds.go`) adds the winning classification offset to the
CVSS base. Shipped default offsets (`FedRAMP20xDefaults`,
`internal/service/risk_profile_defaults.go`):

| Class | Offset | CR / IR / AR |
|---|---|---|
| Boundary Asset | +2.5 | High / High / Moderate |
| ID, Secrets & Control | +2.0 | High / High / High |
| Multi-Tenant Federal Data Store | +2.0 | High / High / High |
| Single-Tenant Federal Data Store | +1.0 | High / High / Moderate |
| Fed Processing | 0.0 | Moderate / High / Moderate |
| Non-Fed Processing | -1.0 | Low / Moderate / Moderate |
| Ancillary | -2.0 | Low / Low / Low |

The ladder is normalized around the neutral middle class: Fed Processing sits at 0.0,
so a finding on a plain federal-processing asset rates by its own CVSS alone. The
ladder is high-weighted (inflations reach +2.5, discounts bottom at -2.0): asset value
can raise a word further than it can lower one.

Under `scoring_mode='pain'` the offset passes through the asymmetric scaling rule
(`ScaleRoleOffset` with `OffsetSeverityScale`, `internal/scoring/calculator/rounds.go`):
a **positive** offset is multiplied by the finding's own effective severity divided by
10 (linear, clamped to [0,1]); a **negative** offset applies flat. On the
`adjusted_cvss` path (every pre-cutover tenant) all offsets apply flat.

CR/IR/AR enter separately, only under pain mode: the five-step-resolved per-axis
triple (see Data source) feeds `DeriveAssetCriticality`, which maps it to
a 1..5 scalar (High on 2+ objectives = 5, exactly one High = 4, no High but a Moderate
high-water mark = 3, all Low = 2), and `criticalityNCeiling`
(`internal/scoring/pain/rate.go`) caps only the multi-agency breadth lift: final
rating = `max(word-derived N, min(breadth-lifted N, ceiling))`. The ceiling can never
pull a rating below what the calibrated word implies on its own. The KEV floor is
applied after the ceiling and wins over it by design (see the exploitability dossier).

## Derivation

**Calibrated layer: the word thresholds and the scaling rule.** 90 golden findings
were run through the real production pipeline (not a re-implementation) in pain mode
with the default profile, capturing each finding's true adjusted scalar. Four
prompted AI-model personas (not human assessors; see the disclosure below)
blind-labeled every finding on overall impact severity (scalar withheld):
Fleiss kappa 0.897. The scaling rule was chosen by a seven-candidate shape sweep
through the real pipeline; the positive-only family won (ordinal loss 10 vs 11, zero
under-calls vs up to five for the alternatives), and linear was locked as the simplest
of the tied curves. The threshold triple was re-locked at the refinement campaign's U8 stage
(2026-09-10) against the merged 94-vector golden set (the original 90 plus
four under-sampled quadrant vectors, G125-G128): {0.1095, 0.3083, 0.4924} at
denominator 21.0 (`pain.MaxImpactScalar`, up from 16.0 — U8 added a
base-independent cross-tenant data-access impact term, T=5.0, that can stack
on a CVSS-10-saturated finding, which raises the realizable maximum by
exactly T). The triple was fit by minimizing ordinal loss under the same
zero-under-call constrained search as the original lock: 84/94 exact (the
maximum achievable by any monotone triple on these labels), leave-one-out
cross-validation 89.4% (equal to training, so not overfit), Fleiss kappa
0.874, and every residual error over-calls severity, never under-calls. A CI
guard pins the reproduction and the no-under-call direction.
Full record: `internal/scoring/pain/calibration/CALIBRATION.md` ("The U8
base-independent cross-tenant impact term").

**Assessor disclosure** (required reading before citing the kappa): the four
assessors are four AI-model persona lenses (strict 3PAO, mission owner, offensive
red-teamer, FedRAMP PMO / FIPS-199), each prompted separately and blind, not four
humans. The 2-2 ties were adjudicated by the accountable scoring owner, i.e. the
vendor of the product being calibrated. An independent human validation pass over the
label set is a tracked pre-GA work item. Until it lands, this is an
internally consistent calibration, not externally validated ground truth.

**Judgment layer: the offset magnitudes.** The calibration explicitly does **not**
certify these values. It certifies the cut and the scaling rule *given* the offset
tables; the magnitudes themselves were authored, not fit. The accountable scoring
owner supplied a per-value rationale for all seven offsets (recorded 2026-09-09;
values match `FedRAMP20xDefaults` exactly):

| Class | Offset | Rationale |
|---|---|---|
| Boundary Asset | +2.5 | Blast radius plus simultaneity: a compromised trust-zone chokepoint reaches everything behind it at once. |
| ID, Secrets & Control | +2.0 | Direct access: compromise yields credentials or control outright, no further pivot required. |
| Multi-Tenant Federal Data Store | +2.0 | Cross-tenant scale: one compromise exposes many tenants' federal data. |
| Single-Tenant Federal Data Store | +1.0 | Real federal data, bounded blast radius: one tenant's worth. |
| Fed Processing | 0.0 | Context-dependent: impact rides the finding itself; the neutral middle. |
| Non-Fed Processing | -1.0 | Pivot-only value: no federal data on the asset; its worth to an attacker is as a stepping stone. |
| Ancillary | -2.0 | No meaningful pathway to federal data or control. |

The rationale grounds each value's **sign and the ladder's ordering**, not the
numeric magnitudes: 2.5 versus 3.0 for Boundary still has no derivation, so the
magnitudes remain judgment values. Two choices in the table deserve explicit
expert review and stay disclosed for an outside reviewer:

- **Boundary above ID, Secrets & Control**: the ladder ranks chokepoint
  simultaneity (+2.5) above direct credential access (+2.0). Both rationales are
  strong; the ordering between them is a deliberate call, not a derivation.
- **The pivot-risk deferral**: the Non-Fed Processing discount assumes an
  asset's stepping-stone value is priced elsewhere in the equation (reachability
  in Round 2, proximate context in Round 5), not by this factor. If those rounds
  under-price pivot risk for a tenant's topology, the -1.0 discount is doing
  double duty.

Provenance state:

- The offset-magnitude provenance memo mandated at the 2026-08-20 review is
  **satisfied** by the table above, by decision (recorded in the
  dossier README's "Offset-magnitude grounding decision"): the per-value
  rationale is the provenance record, and the magnitudes stay **justified** as
  their terminal classification. No magnitude-derivation memo is owed; the two
  review points above stay disclosed, and the README names the triggers that
  would reopen the magnitudes for fitting.
- The CR/IR/AR triples have **no equivalent per-value rationale table**; this is
  disclosed under the same decision, not a pending deliverable.
- Falsifiable check available today: the golden set exercises the offsets in
  combination, and the fit degrades if a magnitude is badly wrong for the labeled
  scenarios. That is an indirect check, not a validation of each value.
- Review commitments: the low-asset discount floor question — checked
  against panel evidence at the campaign's U9 stage (golden vector G132, unanimous
  narrow) and **declined**: no floor is built, the flat-discount result stands
  vindicated — and the CR/IR/AR sourcing model, **delivered** at U10
  (the five-step resolution chain above); both described under Disclosed limits.
- Reopen/guard: any offset-table edit reopens the calibration (CALIBRATION.md reopen
  list) and, on a pain-mode tenant, trips the envelope checksum immediately.

**Judgment layer: CR/IR/AR and the ceiling.** The per-class CR/IR/AR triples were
ratified from FIPS 199 categorization reasoning (e.g. Boundary Asset carries CR/IR
High despite holding no federal data, on the pivot rationale). The
`DeriveAssetCriticality` collapse rule and the `criticalityNCeiling` mapping
(criticality 5 permits N5, 4 permits N4, 3 permits N3, 2 and below permit N2) are
authored policy. Their falsifiable anchor is the ratified guarantee they preserve: an
all-Low asset can never reach N5 by agency breadth alone. Neither is calibrated, and
the golden panel never saw the ceiling (it acts above the word level).

**Judgment layer, now closed: the CR/IR/AR resolution graph (U10).**
Before the resolution-graph change, the two halves of this factor resolved through different
graphs: the classification offset fell back from a direct asset assignment
to the union of group assignments, but CR/IR/AR read direct classification
assignments only and defaulted to `moderate` otherwise
(`repository/risk_analysis.go:629-646`, before the resolution-graph change) — a group-classified
fleet collected the offset but a phantom-moderate ceiling, so an identical
finding could rate N4 via a group tag and N5 via a direct tag (design-review
finding F2.2, HIGH, pain-only). A second, lower-severity divergence
(F2.8, LOW) meant an unclassified asset's criticality defaulted differently
depending on which rater scored it: `moderate` (ceiling N3) at the per-asset
rater, `Low` high-water (ceiling N2) at the group rater. The resolution-graph change closes both:
the shared `criticalitysql` fragment gives CR/IR/AR the same asset-else-group
fallback the offset already had (step 1/2/3 above), and both raters now
resolve an unclassified subject through the identical five-step chain (steps
4/5), so there is one unclassified-subject fallback across both raters. Both
findings are **CLOSED by the resolution-graph change** (folded into its scope at the
2026-09-09 factor walkthrough, delivered 2026-09-11); their
history stays recorded here as the divergence the resolution graph fixed,
not as open findings. The group-rater parity audit re-checked F2.8:
`TestRoundRunnerGroupRater_RateGroupContext_CRIARResolution` ("zero-classification
group resolves the same as a zero-classification asset") pins the moderate
triple, and the field-by-field parity guard
(`TestRoundRunnerGroupRater_RoundContextParity`) keeps CR/IR/AR on the
real-value side of the group lane (see Disclosed limits, "Group view").

## Orthogonality

Signals this factor could double-count against, walked one by one:

- **CVSSOffset vs CR/IR/AR**: the historical double-count in this factor's own
  design. Resolved: the offset is the sole word-lane carrier of asset value; CR/IR/AR
  limit only the breadth lift and can never discount below the word. The seed source
  comment records that an earlier "one term, no double-count" claim was false under
  the old hard cap and was fixed by this rule.
- **Exposure tier (Round 2)**: measures network position, not asset value. A public
  boundary appliance legitimately collects both the Boundary offset and the
  Public-Unauthenticated tier offset; they answer different questions.
- **Exploitability and proximate signals (Rounds 3/5)**: finding-centric evidence.
  They are deliberately not severity-scaled (asset role scales, finding evidence does
  not), so asset value cannot amplify them.
- **Agency breadth**: enters only through the fixed VER-EVA-EPA lattice
  (`MapToNRating`), and the ceiling limits exactly this lift. Designed interaction,
  named: criticality caps breadth, nothing else.
- **KEV floor**: applied after the ceiling and wins over it. Designed exception:
  actively-exploited trumps asset value, so a KEV finding on a low-value asset still
  floors at N4.
- **Public-data-exposure signal** (`applyPublicDataExposure`,
  `internal/scoring/calculator/misconfig.go`): reads the winning classification's
  ConfReq-High attribute as a **gate**, not as a second offset. Designed reuse of the
  CR attribute; the +0.5 it adds is a misconfiguration-class term, covered by its own
  calibration section.

## Composition

- **Lane**: the impact-word lane. Round 1 of the round runner moves the adjusted
  scalar, which moves the severity word, which moves the N-rating.
- **Can move**: the word (both directions), and through the ceiling it can block a
  breadth lift. Through the N-rating it moves the remediation-deadline **row**.
- **Cannot move**: the deadline **column** (exploit category); that is reachability
  and exploitability territory. It also cannot raise a rating past what evidence
  supports on the `adjusted_cvss` path (the unevidenced-N5 cap, `capUnevidencedN5`,
  acts above it).
- **Score-moving vs inert**: score-moving on both paths. Flat offsets on
  `adjusted_cvss` (all live tenants today), severity-scaled positives on pain.
  CR/IR/AR are inert on `adjusted_cvss` (read only by the pain rater).

## Code alignment (checked 2026-09-11)

Verified against the live tree on 2026-09-11 (the resolution-graph change merged):

- `internal/service/risk_profile_defaults.go`, `FedRAMP20xDefaults`: all seven
  offsets and CR/IR/AR triples as tabled above; the F5 division-of-work comment
  present.
- `internal/scoring/calculator/rounds.go`: `OffsetSeverityScale` (linear base/10,
  clamped), `ScaleRoleOffset` (positive-only scaling), Round-1 application via
  `roleOffset` in `Run`.
- `internal/scoring/calculator/offsets.go`: `ResolveWinningClassificationOffset`
  (max over assignments, asset overrides group); `resolveClassificationIDs`, the
  whole-set rule `criticalitysql`'s step 3 mirrors.
- `internal/repository/criticalitysql/criticalitysql.go`: `ResolveExpr`/`Axes`/
  `GreatestExpr`, the single five-step per-axis SQL fragment. Composed
  into `internal/repository/risk_analysis.go` (`GetAssetDataForTenant`, the bulk
  per-tenant scoring query), `internal/repository/asset.go` (`getAssetCriticality`,
  the single-asset display path), and `internal/ingestion/system_impact_resolver.go`
  (`ResolveAssetImpactLevel`, the ingestion system-impact resolver, via
  `GreatestExpr`). All three call sites
  confirmed emitting the identical fragment — the divergence F2.2/F2.8 described
  above cannot recur silently because there is exactly one place the rule is
  written.
- `internal/scoring/pain/rate.go`: `criticalityNCeiling`, `Rate` (ceiling caps lift
  only; `BreadthLiftCeilingLimited` audit flag), `models.DeriveAssetCriticality`.
- `internal/scoring/pain/policy.go`: locked triple {0.1095, 0.3083, 0.4924} and
  `MaxImpactScalar = 21.0` (U8 re-lock, superseding the pre-U8 {0.1438, 0.4047,
  0.6678} at 16.0).
- **No divergence (a previously-flagged stale comment is now correct)**: the seed
  comment in `risk_profile_defaults.go` (verified 2026-09-11, lines ~66-79) now reads
  that CR/IR/AR feed the breadth-lift ceiling and the asset's FIPS 199 system-impact
  level "(display only — a later change made the remediation-deadline matrix impact-agnostic,
  so this axis no longer feeds any SLA clock)". An earlier revision of this dossier
  flagged the comment as stale for still claiming CR/IR/AR fed "the system-impact level
  for deadlines"; that claim has since been removed from the comment, so the flag is
  retired. The comment's ceiling claim and its impact-agnostic-deadline note both match
  `internal/deadline/matrix.go` (the matrix consults no system impact).

## External positioning

- **CVSS v3.1 / v4.0 Environmental metrics (FIRST.org specification)**: CVSS defines
  CR/IR/AR as Environmental Security Requirement multipliers that re-weight the
  impact sub-scores. VER **diverges**: it borrows the CR/IR/AR vocabulary and FIPS 199
  grounding but applies them as a breadth-lift ceiling, and carries asset value as an
  additive offset instead of a multiplier. Rationale: an additive ladder is auditable
  per round in the trace, and the calibrated word cut ties the combined result to
  panel labels, which a spec-formula recomputation would not.
- **SSVC (CERT/CC v2; CISA SSVC)**: the Mission Impact / Mission Prevalence and Human
  Impact decision points are the closest analogue: stakeholder-specific asset value
  moving the decision. VER **matches** the intent (asset context changes the outcome)
  but expresses it continuously (an offset on a scalar) rather than as a decision-tree
  branch, so the effect is graded rather than categorical.
- **EPSS (FIRST)**: models exploitation probability only; no asset-value input.
  Orthogonal by design; VER agrees and keeps asset value out of its exploitability
  signals.
- **CISA KEV practice (BOD 22-01)**: KEV due dates ignore asset criticality. VER
  matches in the deadline lane (the matrix has no asset-value axis) and adds asset
  value only in the impact lane.
- **FIPS 199 / SP 800-60**: the source of the CR/IR/AR vocabulary and the
  high-water-mark idea in `DeriveAssetCriticality`. VER's per-class triples are an
  application of that reasoning, not a quotation of it.

## Alternates considered

- **CVSS Environmental CR/IR/AR as multipliers** (the spec's own mechanism):
  evaluated (External positioning) and rejected. VER borrows the FIPS-199-grounded
  CR/IR/AR vocabulary but applies it as a breadth-lift ceiling and carries asset value
  as an additive offset, because an additive ladder is auditable per round in the trace
  and the calibrated word cut ties the combined result to panel labels, which a
  spec-formula recomputation would not.
- **A CR/IR/AR hard-cap on the rating** (a real earlier VER design, not a hypothetical):
  shipped, then rejected — it stacked a second asset-value discount on the offset the
  panel had already priced and contradicted golden vector G49; replaced by the
  ceiling-limits-breadth-only rule.
- **A low-asset discount floor**: checked against panel evidence at campaign
  stage U9 (golden vector G132, unanimous narrow) and **declined** — the flat-discount
  result matched the label, so no floor is built.
- **SSVC Mission/Human-Impact decision-tree branches**: considered (External
  positioning); VER matches the intent (asset context changes the outcome) but expresses
  it continuously as an offset rather than a categorical branch.
- **EPSS-only ranking** and a **learned/ML asset-value model** were **not formally
  evaluated**: EPSS carries no asset-value signal and cannot substitute for this factor,
  and no labeled asset-value training set exists, so the shipped approach is a
  hand-authored ordinal ladder whose combined effect is tied to the golden-vector panel.
- **Fitting the offset magnitudes** with a factorially designed labeled set (vary one
  classification at a time so each offset's contribution is isolated): considered and
  **declined** (reasoning and reopen triggers in the dossier README's
  "Offset-magnitude grounding decision"). The set it needs is several times the
  94-vector golden set, a small panel invites overfitting that many parameters, and
  its labels would precede independent human validation. No structural
  alternate for this factor is queued.

## Disclosed limits

1. **Offset magnitudes are not calibrated.** Only the cut and the scaling rule are.
   Every value now carries a recorded rationale (the Derivation table), but the
   rationale grounds sign and ordering, not the numeric magnitudes. By decision
   (dossier README) that rationale is the provenance record and the
   magnitudes stay **justified**; no fitting campaign is owed, and the README
   states what would reopen them.
2. **The low-asset discount floor was checked against panel evidence and
   DECLINED (campaign U9, 2026-09-10).** A debilitating finding on a
   low-value asset still reaches N4: the ceiling limits only the breadth lift,
   and pain-mode discounts apply flat, so the -2.0 Ancillary discount is the
   only surviving lever against a base-10 finding. The severe-on-discounted-asset
   shape (golden vector G132: a severe finding on a genuinely low-value,
   segmented asset) joined the campaign's quadrant/probe golden-vector round;
   the blind panel labeled it unanimous **narrow**, matching the pipeline's word
   with no floor mechanism in place. Per the stage-2 rule (labels not
   revisited, tolerances not widened), a matching label is evidence the
   mechanism is unneeded: no discount floor is built, and none is planned
   absent a future exemplar that contradicts G132.
3. **Tenant data levers move ratings and deadlines with no integrity guard.**
   Classification assignments, per-asset CR/IR/AR overrides, and
   `serving_agency_count` are ordinary tenant data writes, yet each moves ratings
   AND re-anchors SLA deadlines. The envelope hashes the offset TABLE only;
   data-level assignments are outside it by design. Post-facto classification
   downgrades are a gaming vector handled as an integrity-monitoring concern, not a
   scoring change.
4. **Asset-overrides-group is absolute and silent.** One asset-level tag voids a
   more-critical group classification with no flag, and a discount tag on an asset
   whose group carries an inflation is a no-op under max-wins resolution. The
   resolution rule is deliberate; its silence is the limit.
5. **The CR/IR/AR sourcing model was open; it is now DELIVERED
   (merged 2026-09-11).** The triples resolve through the five-step
   per-axis chain in `criticalitysql` (see Data source): asset override, then
   group-override MAX, then the classification high-water-mark over the
   asset's effective classification set, then the tenant's active risk-profile
   system FIPS 199 categorization, then the `moderate` fail-safe — replacing
   the old direct-classification-only, moderate-default resolution and the
   two divergences it produced (F2.2, F2.8; see the Derivation section's
   closed-finding note). New write surfaces let an operator set the chain's
   steps directly: `PATCH /assets/{id}/criticality` (step 1) and
   `PATCH /asset-groups/{id}/criticality` (step 2) set the override
   columns `criticalitysql` reads first; the risk-profile's system
   categorization fields set step 4.
6. **The labeling panel is AI personas, not humans**, and ties were owner-adjudicated.
   Human validation is pending.
7. **Ten residual one-band over-calls** remain in the golden set; the panel separates
   them by finding type, a dimension no monotone function of (base, asset role) can
   express. They are documented, all in the conservative direction, and must not be
   relabeled to force a prettier fit.
8. On the live `adjusted_cvss` path the offsets apply flat, so the
   offset-over-weighting problem the scaling rule fixes still exists for pre-cutover
   tenants; the unevidenced-N5 cap (`capUnevidencedN5`) bounds its worst expression.
9. **Group view: the group lane reads one agency.** The group-context
   rater (`internal/service/vulnerability_group_rater.go`, the read-only
   "affected asset groups" view, never persisted) resolves CR/IR/AR exactly
   as the asset subject does and places the group's own
   classifications and tier as the asset-level inputs, so the offset and the
   ceiling match. `serving_agency_count` is a per-asset field with no group
   analog, so the group view rates as one agency: the VER-EVA-EPA breadth lift
   never fires there. This is a disclosed exclusion, listed in the rater's
   parity guard (`TestRoundRunnerGroupRater_RoundContextParity`); the full
   field-by-field disposition is in the exploitability dossier's "Group view"
   limit.
10. **An asset that serves no agency gets a simulated rating.**
   Every VER-EVA-EPA band from N1 to N5 needs at least one agency, so a
   finding on an asset that serves none has no PAIN of its own. Since
   migration 000166, the column accepts 0 (the default stays 1), but an asset
   update accepts 0 only while config `scoring.zero_agency_count_enabled`
   (`VDR_SCORING_ZERO_AGENCY_COUNT_ENABLED`) is on. Off, the default, the
   update refuses 0 with the same 400 the `min=1` tag gave before. Hosted prod
   runs with it off until the significant change notification for it, so on prod no row
   reaches 0 and nothing below applies there. `GET /scoring/pain-policy`
   reports the flag as `zero_agency_count_enabled`. For a count of 0, `pain.Rate` computes the rating exactly as for one agency
   (`MapToNRating` rates any count below 2 on the one-agency column), so no
   rating and no deadline moves. It sets `simulated: true` in
   `pain_components`, and `serving_agency_count` keeps the real 0. Every
   report surface that prints the rating labels it from that persisted flag
   (the VER reports' `potentialAgencyImpact` opens with "Simulated rating: ...";
   a CSV or XLSX report cell reads "N4 (simulated)"; a PDF cell reads "N4*"
   with a footnote; the JSON form of the detailed vulnerability report keeps
   the bare rating and adds `impact_rating_simulated: true`). The one
   exception is the vulnerability data export (CSV, XLSX, JSON), which keeps
   the bare rating because programs parse it. The incident classifier (`FindOpenIncidentCandidates`) skips a finding
   whose asset has a count of 0, because a simulated rating is not an effect on
   any agency. The basis is FedRAMP's staff reply on the public forum, not rule
   text: "There is no PAIN without agency impact ... would expect folks who
   take this seriously to simulate PAIN"
   (https://github.com/FedRAMP/community/discussions/146#discussioncomment-18402431).
   The group view (limit 9) passes no count, so its rating also reads as one
   agency; that view is never persisted and prints no label.

## Classification justification

Mixed, and honestly split: the parts of this factor that decide where a finding's
word falls given the tables (the thresholds and the scaling rule) went through a
documented, reproducible, adversarially reviewed calibration with locked artifacts,
CI guards, and stated reopen conditions, so they are **calibrated** with the AI-panel
disclosure attached. The table values themselves and the CR/IR/AR ceiling machinery
were authored by the accountable owner with partial rationale, are guarded against
silent change, so they are **justified**, and this dossier does not present them as
anything stronger. The CR/IR/AR resolution graph and the low-asset
discount-floor question are both now **resolved**: the resolution-graph change delivered a
single shared five-step rule closing findings F2.2/F2.8, and the discount-floor question was checked
against panel evidence (G132) and declined — no floor is built. The offset
magnitudes stay **justified** by decision: their per-value rationale is the
provenance record, and the dossier README states the triggers that would reopen them.
