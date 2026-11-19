# Prevalence

Classification: **justified** (no empirical fit is claimed for any constant)

## Definition

FedRAMP 20x defines the factor in rule VER-EVA-EFA of the Consolidated Rules for 2026
(Vulnerability Evaluation and Reporting, 2026-06-24,
<https://www.fedramp.gov/2026/providers/rev5/rules/vulnerability-evaluation-and-reporting/>):

> Providers SHOULD consider at least the following factors when considering the context of the
> cloud service offering to evaluate detected vulnerabilities: […]
> Prevalence: How much of the cloud service offering is affected by the vulnerability?

VER's operational reading: prevalence is the **share of the offering** a vulnerability touches,
measured per tenant as *affected ACTIVE assets ÷ the tenant's ACTIVE assets*. The offering is the
tenant's asset inventory; the affected portion is the distinct active assets carrying a finding
for the CVE.

VER deliberately reads "how much of the offering" as magnitude of spread, not as a
findings-count-within-asset-class measure. The rule asks how much of the offering is affected;
a base-image CVE present on 80% of one asset class has demonstrably spread through the offering
and must rank prevalent, even if it is confined to a single class. A class-spread refinement
(how many distinct asset classes the CVE touches) is a possible future addition to the treatment;
it is not the definition, and it is not implemented.

## Data source

The factor reads only data VER already holds; no new feed is introduced.

- **Numerator**: distinct active assets with a finding for the CVE. Computed by
  `activeAffectedAssetCountExpr` in `internal/repository/vulnerability.go`:
  `COUNT(DISTINCT av.asset_id) FILTER (WHERE a.status = 'active')` over
  `vdr.asset_vulnerabilities` joined 1:1 to `vdr.assets` (the join is on the assets primary key,
  so it never changes row multiplicity and the pre-existing unfiltered `affected_asset_count`
  keeps its exact semantics).
- **Denominator**: the tenant's active-asset count. Computed by
  `VulnerabilityRepository.CountActiveAssets` (`internal/repository/vulnerability.go`):
  `SELECT COUNT(*) FROM vdr.assets WHERE status = 'active'`, resolved **once per request** by the
  service layer, never per row and never from request input.
- **Scoping**: both statements run through the RLS-aware executor, so Postgres row-level security
  confines each to the requesting tenant.
- **Freshness**: both values are read live at request time. There is no stored prevalence column
  and no sync job; the ratio moves the moment ingestion, asset lifecycle changes, or staleness
  auto-inactivation move the underlying tables.

## Formula

For a tenant with active-asset total `T > 0` and a CVE with active affected count `n`:

```
ratio  = min(n / T, 1.0)                  // cap is defensive; n ⊆ T by construction
display = round(ratio, 4 decimal places)  // math.Round(ratio*10000)/10000
bucket  = PrevalenceBucketFor(ratio)      // from the RAW ratio, not the rounded one
```

Bucket boundaries are upper bounds, inclusive, defined once in
`internal/models/vulnerability.go`:

| Bucket | Range | Constant |
|---|---|---|
| 1 | [0, 0.01] | `PrevalenceBucket1Max = 0.01` |
| 2 | (0.01, 0.05] | `PrevalenceBucket2Max = 0.05` |
| 3 | (0.05, 0.20] | `PrevalenceBucket3Max = 0.20` |
| 4 | (0.20, 0.50] | `PrevalenceBucket4Max = 0.50` |
| 5 | (0.50, 1.0] | (no constant; the default case) |

Edge semantics:

- **Ratio exactly 0 → bucket 1.** A CVE whose affected assets are all inactive is computable and
  simply not prevalent (a "dead" CVE).
- **Not computable → absent, never bucket 1.** When the tenant has zero active assets, or in
  provider (cross-tenant) context, `prevalence_ratio` and `prevalence_bucket` are omitted from
  the response entirely. Absence and "bucket 1" are distinct states by design.
- **Filters and sort use the raw quantities.** The `min_prevalence` / `max_prevalence` API bounds
  compile to a HAVING clause over the same numerator expression divided by the bound denominator
  (inclusive comparisons); the `prevalence` sort key orders by the raw numerator (within one
  tenant request the denominator is constant, so numerator order is ratio order). Bounds that are
  non-finite (`NaN`, `Inf`) or outside [0, 1] are rejected at the handler
  (`isValidPrevalenceBound`), because Postgres float8 comparison against NaN would silently empty
  or no-op the catalog.

## Derivation

Every constant in this factor is a judgment value. None is calibrated.

**The bucket boundaries (0.01, 0.05, 0.20, 0.50).** Prevalence ratios in real estates concentrate
near zero: most CVEs touch one host, one image, or one small service, and only a base-image or
platform-wide CVE approaches the whole inventory. A linear five-way cut (0.2/0.4/0.6/0.8) would
put nearly every CVE in bucket 1 and discriminate only among the rare platform-wide cases —
exactly where discrimination is least needed. Log-spaced cuts place the boundaries where the mass
is. The specific values are round, log-ish steps — 1%, 5%, 20%, 50% — chosen for explainability:
each boundary can be spoken aloud ("more than one in five active assets") and defended to an
assessor without a lookup table. No industry-validated prevalence bucketing exists to fit
against; CVSS, EPSS, and SSVC (see External positioning) offer no estate-share scale to borrow.

**Falsifiable check.** The boundaries are wrong if the observed bucket distribution over real
tenant data is degenerate: if, across tenants with a computable denominator, more than 90% of
catalog CVEs land in a single bucket, or buckets 4–5 are empty across every tenant for a full
review period, the cut is not discriminating and the boundaries move. This is checkable from the
catalog API alone; no scoring change is needed to run it.

**Review cadence.** The boundaries are reviewed quarterly against observed distributions, and
unconditionally at the first calibration round that considers promoting the factor (see
Composition). The code comment at the constants marks them PROVISIONAL and names this dossier as
the owner of their derivation.

**The 4-decimal display rounding.** Presentation precision only: 4 places distinguish one asset
in an estate of 10,000 without implying false precision beyond that. It has no semantic role
(the bucket and the filters use the raw ratio).

**The 1.0 cap.** Defensive only. The numerator is a subset of the denominator in a consistent
read; the cap guards the invariant against edge conditions, not a modeled phenomenon.

## Orthogonality

Prevalence is score-inert (see Composition), so it cannot double-count anything in the scored
pipeline today. The walk below demonstrates it is also conceptually orthogonal, because the
promotion path inherits this obligation in full.

- **Agency-breadth lift (`ServingAgencyCount`, `internal/scoring/calculator/rounds.go`; applied
  by `MapToNRating` in `internal/scoring/pain`).** Breadth measures cross-*agency* mission reach:
  how many federal agencies the tenant's system serves. Prevalence measures within-*offering*
  asset share. Different numerators, different denominators, different lanes: breadth is a scored
  input to the N-mapping (VER-EVA-EPA); prevalence is display-only and never enters the pipeline.
  A CVE can be maximally prevalent in a single-agency estate and minimally prevalent in a
  ten-agency estate; the two signals cannot re-express each other.
- **`affected_asset_count`.** The existing raw count answers "how many assets"; prevalence
  answers "how much of the offering", adding the offering-size normalization the rule asks for.
  Ten affected assets is prevalent in an estate of twelve and negligible in an estate of ten
  thousand; the raw count cannot say which. The count also stays unfiltered by asset status,
  while the prevalence numerator is a separate active-filtered aggregate.
- **Exposure tiers.** Exposure captures *position* (where an asset sits relative to attack
  surface); prevalence captures *spread* (how many assets). A CVE on one internet-facing host is
  high-exposure, low-prevalence; a CVE on every internal build host is the reverse.
- **EPSS / KEV.** Likelihood and evidence of exploitation in the wild, at the population level.
  Prevalence is an estate-level footprint measure and carries no exploitation signal.

No overlap finding is recorded. Because the factor is score-inert by construction, structural
double-counting is impossible today; any promotion to score-moving status must re-run this walk
against the then-current offsets and rounds as a precondition.

## Composition

Prevalence is computed at read time on the tenant CVE catalog (`ListGlobal` / `GetGlobal` in
`internal/service/vulnerability.go`) and is **score-inert by construction**: it never feeds
`adjusted_cvss`, the PAIN scalar, the N-rating, or SLA deadlines. It cannot move a score, a
word, a deadline, or a report obligation. It surfaces as two response fields
(`prevalence_ratio`, `prevalence_bucket`), two filter bounds, and a sort key.

- **Provider suppression.** In provider (cross-tenant) context the service strips every
  prevalence input (bounds, sort key, denominator) and returns no prevalence fields. A ratio
  blended across tenants — some tenant's numerator over an all-tenant denominator, or any
  aggregate of per-tenant ratios — is a wrong number for every reader; suppression is the only
  honest output (`resolvePrevalenceDenominator`).
- **Degrade on denominator failure.** If the active-asset count query fails on a plain catalog
  read, the service logs loudly and serves the response without prevalence — an
  already-supported response shape — rather than failing the whole read path for a display-only
  enrichment. The failure is fatal only when the request's semantics need the denominator: a
  prevalence bound or the prevalence sort key.
- **Report snapshot behavior.** Generated reports serialize the values current at generation
  time. A prevalence value embedded in a generated document is a snapshot; it does not track the
  live catalog as the estate churns, and it can legitimately differ from the API's current value.
  One snapshot also means ONE denominator per document: the report stamp consumes the
  whole-catalog read (`ListGlobalCatalog`), which resolves the active-asset count exactly once
  for the entire read — a paged read that re-resolves per page could stamp one immutable
  document with internally inconsistent prevalences when the count changes mid-pagination.
- **Gate on status change.** Making prevalence score-moving requires the calibration round
  described here, not a flag flip: prevalence-varying golden scenarios added to the golden set;
  blind panel labels over them; re-derivation of the normalization denominator (any new positive
  offset raises the achievable maximum above the locked `MaxImpactScalar = 21.0` in
  `internal/scoring/pain/policy.go`, current as of the campaign's U8 cross-tenant-term
  re-lock, 2026-09-10 — the same rule that applied at 16.0 applies at 21.0: promoting a factor
  to score-moving still requires re-deriving the denominator by its own realizable maximum); and
  a threshold refit of the locked word cuts. Until that
  round runs, the factor is deliberately display-only, and the coverage summary row for this
  factor must read "computed and surfaced (API and FedRAMP-report surfaces), score-inert,
  promotion path defined" — never a bare "implemented".

## Code alignment

Verified 2026-09-09 against the implementation branch. Files and identifiers checked:

- `internal/models/vulnerability.go` — `PrevalenceBucket1Max` (0.01), `PrevalenceBucket2Max`
  (0.05), `PrevalenceBucket3Max` (0.20), `PrevalenceBucket4Max` (0.50), `PrevalenceBucketFor`
  (inclusive upper bounds; ratio 0 → bucket 1), the `PrevalenceRatio` / `PrevalenceBucket` /
  `ActiveAffectedAssetCount` field contracts, and the `MinPrevalence` / `MaxPrevalence` /
  `ActiveAssetTotal` filter fields.
- `internal/repository/vulnerability.go` — `activeAffectedAssetCountExpr`, `CountActiveAssets`,
  the HAVING bounds in `buildGlobalHavingClause` (inclusive `>=` / `<=`, `NULLIF` guard so an
  unresolved denominator matches nothing, fail-closed), `prevalenceDenominator`, and the
  `prevalence` entry in `buildGlobalVulnerabilityOrderByClause`.
- `internal/service/vulnerability.go` — `resolvePrevalenceDenominator` (once-per-request
  resolution, provider suppression, degrade-on-failure), `applyPrevalence` (cap at 1.0,
  4-decimal display rounding, bucket from the raw ratio, absent when `activeAssetTotal <= 0`),
  and `ListGlobalCatalog` (whole-catalog read with the denominator resolved exactly once for
  the read — one denominator per generated report document).
- `internal/service/report_generator.go` — `stampFedRAMPPrevalence` consumes the whole-catalog
  read (`ReportDataProvider.ListGlobalCatalog`) and never derives a ratio itself; a
  catalog-read failure degrades to the prevalence extension being absent, not a failed report.
- `internal/api/handler/vulnerability.go` — `isValidPrevalenceBound` (finite, in [0, 1]).

No divergence between this dossier and the cited code was found. The report-surface claim in
Composition describes generation-time serialization semantics of the report path
(`internal/service/report_generator.go` builds documents from data read at generation time);
changes to any cited file must update this section in the same change.

## External positioning

- **SSVC** (CISA SSVC guide; Spring et al., SEI, "Prioritizing Vulnerability Response: A
  Stakeholder-Specific Vulnerability Categorization", <https://www.cisa.gov/ssvc>) is the nearest
  external treatment. Its *Mission Prevalence* decision point measures how essential the affected
  component is to the organization's mission (Minimal / Support / Essential) — a criticality-like
  judgment, not an asset-share ratio. Its *Utility* point (automatability × value density)
  gestures at how widely an exploit pays off, population-wide. Neither measures share of one
  provider's estate. VER deliberately diverges: FedRAMP's wording ("how much of the cloud service
  offering is affected") is an estate-share question, and a ratio over the tenant's own inventory
  answers it directly where SSVC's categorical points do not.
- **CVSS** (v3.1 and v4.0 specifications, <https://www.first.org/cvss/>) has no prevalence
  metric. Base, Threat/Temporal, and Environmental metrics all score one vulnerability on one
  system; nothing in the framework counts affected instances. VER therefore adds prevalence
  outside the CVSS pipeline rather than bending an Environmental metric to carry it.
- **EPSS** (<https://www.first.org/epss/model>) is population-level: the probability that a CVE
  is exploited in the wild anywhere in the next 30 days. It says nothing about how widely the CVE
  sits in a particular estate. VER surfaces EPSS separately as a likelihood signal; prevalence is
  the estate-footprint complement, not a substitute.
- **FedRAMP** states the factor as a SHOULD-level question and gives no measurement
  specification. The provider chooses and justifies a treatment; this dossier is that
  justification.

## Alternates considered

- **A linear five-way cut** (0.2 / 0.4 / 0.6 / 0.8): evaluated (Derivation) and rejected
  as degenerate — real prevalence ratios concentrate near zero, so a linear cut would put
  nearly every CVE in bucket 1 and discriminate only among the rare platform-wide cases.
  Log-ish round steps (1% / 5% / 20% / 50%) place the boundaries where the mass is and
  are each speakable to an assessor.
- **A class-spread refinement** (how many distinct asset classes the CVE touches, rather
  than raw asset share): named as a possible future addition (Definition), **not
  implemented** — the rule asks "how much of the offering", which an estate-share ratio
  answers directly.
- **SSVC Mission Prevalence / Utility**: considered (External positioning) — Mission
  Prevalence is a criticality-like mission-essentiality judgment and Utility is
  population-wide, neither an estate-share measure, so VER diverges with a ratio over the
  tenant's own inventory.
- **CVSS (no prevalence metric) and EPSS-only ranking**: CVSS scores one vulnerability on
  one system and EPSS is population-level; neither counts affected instances in an estate,
  so neither is a substitute.
- **A learned/ML prevalence model** was **not formally evaluated**: the formula is a ratio
  of two counts — definitional, not parameterized — so no fitting procedure was run and no
  empirical fit is claimed. Promotion of the factor from score-inert to score-moving is the
  queued structural change, gated on a full calibration round (Composition), not on a
  model swap.

## Disclosed limits

- **Ingestion completeness.** The denominator is the tenant's assets *as VER knows them*. If
  ingestion covers only part of the estate, the denominator shrinks and every ratio inflates. A
  tenant onboarding one asset class at a time will see prevalence overstate spread until
  ingestion is complete. The factor's honesty is bounded by inventory completeness.
- **Asset-status drift — any transition, not only staleness auto-inactivation.** Any `active → inactive` transition
  moves both numerator and denominator, so ratios move without any new finding. The opt-in
  staleness auto-inactivation is one source; a plain tenant-admin asset-status edit
  is another, available to every tenant with no feature flag. A tenant can shrink a specific
  CVE's reported prevalence by relabeling affected hosts inactive and reverting later —
  report-optics movement with no scoring effect (the factor is score-inert). Ratio movement is
  not, by itself, evidence of spread or remediation; an audit-trail cross-check (flagging
  prevalence drops driven by status transitions with no matching decommission workflow) is a
  possible future hardening, not shipped.
- **Display rounding vs raw-ratio boundaries — decided.** The displayed ratio rounds to 4 decimal
  places; the bucket and the filter bounds use the raw ratio. Near a boundary these can appear to
  disagree: a raw ratio of 0.05004 displays as 0.05 yet buckets as 3 (the bucket-2 bound is
  0.05 inclusive), and a `max_prevalence=0.05` filter excludes it while the display suggests it
  should match. **Decided (the scoring owner, campaign plan Open Question 1, 2026-09-09): the raw ratio stays
  canonical for computation.** Bucketing and filtering keep operating on the raw
  (uncapped-then-capped, unrounded) ratio; the 4-decimal `PrevalenceRatio` field is presentation
  only and is not canonicalized back into bucket or filter comparisons. Divergence between display
  and bucket/filter is possible only within 0.00005 of a bucket or bound boundary (the 5th decimal
  place), a narrow and disclosed display artifact, not a computation error. This closes the
  question raised above; no code change accompanies the decision (see `applyPrevalence` in
  `internal/service/vulnerability.go`, which now carries the same disposition in its comment).
- **The not-computable state.** A tenant with zero active assets, and any provider-context read,
  gets no prevalence fields. Consumers must treat absence as "not computable", never as zero or
  bucket 1; a consumer that coalesces absent to 0 misreads the contract.
- **Separate-statement snapshot window.** The denominator is resolved in one statement and the
  numerator aggregates in a later statement within the same request, without a shared
  transaction snapshot. Under concurrent writes (an ingest completing between the two reads) the
  ratio can transiently reflect two slightly different states of the estate. The window is one
  request; the next read self-corrects. The 1.0 cap bounds the worst artifact.
- **Provider-context absence.** Cross-tenant operators do not get a portfolio-level prevalence
  signal. That is a genuine capability gap accepted deliberately: no honest single ratio exists
  across tenants (see Composition), and a per-tenant matrix view is future work, not a formula
  change.

## Classification justification

Every constant here — the four bucket boundaries, the display precision, the defensive cap — is
a judgment value with a documented rationale, a falsifiable check, and a review cadence (see
Derivation). No ground-truth set exists for estate-share bucketing, no fitting procedure was
run, and **no empirical fit is claimed**. The formula itself (a ratio of two counts) is
definitional rather than parameterized, which keeps the judgment surface small: the only values
that could pretend to be calibrated are the boundaries, and this dossier states plainly that
they are not. "Justified" is therefore the honest classification. Promotion of the factor to
score-moving status would not change this classification by itself; only a real calibration
round meeting the README's calibrated bar (ground truth, inter-rater statistics, reproducible
fit, locked outputs) could reclassify the layer it validates.
