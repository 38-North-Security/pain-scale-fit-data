# Factor dossier: Known Threats (VER-EVA-EFA)

Classification: **justified** (all layers; no known-threats constant is calibrated)

## Definition

FedRAMP wording (rule VER-EVA-EFA, formerly FRR-VDR-10, FedRAMP Consolidated Rules for
2026, "Vulnerability Evaluation and Reporting"):

> "Providers SHOULD consider at least the following factors when considering the context
> of the cloud service offering to evaluate detected vulnerabilities: […]
> Known Threats: How might already known threats leverage the vulnerability and how
> likely is that?"

VER's operational reading: Known Threats is **confirmed-use evidence** — proof that real
threat actors already leverage this vulnerability. Two evidence classes carry it:

1. **CISA KEV membership** — the U.S. government's curated record of vulnerabilities
   with reliable evidence of active exploitation.
2. **Ransomware-campaign association** — CISA's per-KEV-entry flag that the
   vulnerability is known to be used in ransomware campaigns.

**Division of labor with the Exploitability factor** (see `exploitability.md`): this
program splits threat evidence by kind, and each signal is counted exactly once.
Exploitability owns *likelihood* evidence — the EPSS-top-5% signal (+0.5,
`vuln.epss_percentile >= 0.95`) and the LEV-based exploitability inference — because
EPSS forecasts the probability of exploitation, it does not confirm it. Known Threats
owns *confirmed-use* evidence: the KEV floor and the ransomware offset. The EPSS signal
therefore appears in this dossier only as a boundary marker; its formula, derivation,
and limits live in `exploitability.md`. KEV also crosses over into exploitability (KEV
membership makes `InferExploitability` return true, feeding the exploitability flag and
deadline categories); that crossover is a designed shared input, and the *rating floor*
below is owned solely here.

## Data source

- **KEV catalog:** `KEVService.SyncCatalog` (`internal/service/kev.go`) pulls the public
  CISA feed (`cisaKEVURL`,
  `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`)
  into `vdr.kev_catalog`, then `MarkVulnerabilitiesAsKEV`
  (`internal/repository/kev.go`) flips `is_kev` and `kev_due_date` on matching
  vulnerabilities.
- **Sync cadence:** the `kev_sync` job is the platform's only global (tenant-NULL)
  recurring schedule, seeded to run daily at 02:00 UTC (cron `0 2 * * *`, migration
  `000027_add_recurring_schedules`, corrected by `000034`), handled by
  `KEVSyncHandler` (`internal/scheduler/kev_handler.go`).
- **Between syncs:** a finding ingested for a CVE already in the stored catalog is
  flagged synchronously at ingest — the ingestion processor enriches `IsKEV` and
  floors the ingest-time rating at N4 (`internal/ingestion/processor.go`, KEV
  enrichment and impact-rating derivation). A CVE newly *added* to CISA's catalog is
  invisible until the next daily sync, so worst-case staleness for a brand-new KEV
  entry is about 24 hours.
- **Ransomware flag:** `vdr.kev_catalog.known_ransomware_campaign` stores CISA's
  `knownRansomwareCampaignUse` string. The scoring load query
  (`RiskAnalysisRepository.GetVulnerabilityDataForTenant`,
  `internal/repository/risk_analysis.go`) derives the boolean as
  `COALESCE(k.known_ransomware_campaign, '') NOT IN ('', 'Unknown')` — CISA's own
  vocabulary is "Known"/"Unknown", and only a positive value counts.
- **Fact map:** `calculator.BuildVulnFacts` (`internal/scoring/calculator/facts.go`)
  emits `vuln.kev` / `vuln.is_kev` and `vuln.ransomware_campaign`; the round context
  carries `IsKEV` separately for the floor.

## Formula

Two mechanisms, one signal each.

**1. KEV floor (profile-resolved; default N4).** The seeded "KEV floor" signal
(`service.FedRAMP20xDefaults`, `internal/service/risk_profile_defaults.go`) is
`CELPredicate: "vuln.kev == true"`, `CVSSOffset: 0.0`, `IsFloor: true`,
`FloorRating: N4`, Enabled, Confidence High. It contributes **no scalar offset**; it
marks the rating clamp and emits an audit trace entry
(`applyPredicateRound`, `internal/scoring/calculator/rounds.go`).

Since the floor-profile change the clamp reads the profile: `ResolveKEVFloor`
(`internal/scoring/calculator/nrating.go`) resolves the effective floor once per
evaluation as the maximum `FloorRating` over enabled `IsFloor` signals (nil
`FloorRating` defaults to N4; no enabled floor signal means NO floor applies), carried
on `RoundContext.KEVFloorRating` so both clamp sites read one value. The clamp still
fires only on the finding's stored `is_kev`:

- adjusted_cvss path: `ApplyKEVFloor` (`internal/scoring/calculator/nrating.go`) raises
  any rating below the resolved floor to that floor. Idempotent; ratings at or above
  pass through; a nil resolved floor is a no-op.
- pain path: `RatePain` (`internal/scoring/calculator/rounds.go`) applies the same
  resolved floor **after** the pain ceiling, and the floor wins over the ceiling by design:
  actively-exploited trumps asset value. The credit policy adds the only relaxation, tightened by the **validated-only rule**: the gate reads
  the finding's **validated-only compounded credit** (`rc.PainValidatedCredit`,
  compounding only the human-approved, non-KSI countermeasures applicable to the
  finding — verified `internal/scoring/calculator/rounds.go` ~491), and that
  figure alone must clear `MinFloorRelaxCredit = 0.50`
   (`internal/scoring/calculator/pain_credit.go`). When it does, the floor relaxes
   to the credited word (computed from the applied credit — since the approval gate the
   approval-gated `EffectiveFraction`), bottoming
   out at **N2** — an actively exploited finding is never rated minimal, whatever the
   operator-entered reductions compound to. Before the validated-only rule the gate compared the
   **full** compounding credit against 0.50 paired with a bool ("was any contributing
   countermeasure approved"); that form was launderable — a token-validated
   countermeasure with a negligible share, compounded with a large unreviewed one,
   satisfied the old gate on credit that was mostly never validated. Gating on the
   validated-only figure closes that, and it is a strict tightening: the floor relaxes
   in a strict subset of the cases it used to. **Approval** now gates the credit itself:
   the applied credit (`PainCredit.EffectiveFraction`) may exceed
   `MaxSelfServeCredit = 0.50` only up to the validated-only figure, so unapproved
   credit alone stops at the threshold. The floor mechanics here are unchanged — the
   gate already read the validated-only figure, and the credited word it relaxes to
   now follows the approval-gated applied credit.
- ingest path: KEV findings enter at N4 or above at ingestion time via a provisional
  clamp that still hardcodes N4 (`internal/ingestion/processor.go`); the recompute is
  authoritative and transiently diverges under non-default floors.
- Unevidenced-N5 cap interaction: KEV membership is one of the three evidences that *permits* an
  N5 rating under the unevidenced-N5 cap (`capUnevidencedN5`,
  `internal/scoring/calculator/nrating.go`).

**2. Ransomware campaign offset.** Seeded signal
`CELPredicate: "vuln.ransomware_campaign == true"`, `CVSSOffset: +0.25`, Enabled,
Confidence High. A flat additive Round-3 offset on the adjusted scalar. Because the
ransomware flag exists only on KEV catalog entries, every finding that collects the
+0.25 is also floored at N4; the offset's practical job is to push a
ransomware-associated KEV finding *within and above* the floor (toward N5/debilitating)
relative to a plain KEV finding.

Constants with shipped values, all verified in code:

| Constant | Value | Location |
|---|---|---|
| KEV floor rating | Profile-resolved (`ResolveKEVFloor`): max FloorRating over enabled IsFloor signals; N4 default; removable | `ResolveKEVFloor`/`ApplyKEVFloor` in `internal/scoring/calculator/nrating.go`; `RatePain` in `internal/scoring/calculator/rounds.go` |
| Relaxed floor under credit | N2 (hardcoded) | `RatePain` in `internal/scoring/calculator/rounds.go` |
| `MinFloorRelaxCredit` | 0.50 | `internal/scoring/calculator/pain_credit.go` |
| `MaxSelfServeCredit` | 0.50 (approval gate on the credit itself) | `internal/scoring/calculator/pain_credit.go` |
| Ransomware offset | +0.25 | `FedRAMP20xDefaults` in `internal/service/risk_profile_defaults.go` |
| Seeded `FloorRating` field | N4 (read by the clamp since the floor-profile change) | `internal/service/risk_profile_defaults.go` |

## Derivation

Every known-threats constant is **author judgment**. None is calibrated.

- **Floor at N4.** Rationale: on the FedRAMP N scale, N4 is "catastrophic effect on one
  agency OR serious effect on multiple agencies". Confirmed active exploitation means
  the threat is no longer hypothetical, so the platform refuses to rate it below the
  serious band regardless of how the offsets net out. This mirrors U.S. federal KEV
  practice, where KEV listing triggers mandatory remediation on fixed timelines (CISA
  BOD 22-01) independent of CVSS score. Alternatives: N5 (rejected: KEV listing alone
  does not establish multi-agency catastrophic impact; N5 stays evidence-gated under
  the unevidenced-N5 cap), or a large additive offset instead of a floor (rejected: an offset can be
  netted away by discounts; the design intent is a refusal, not a nudge). Falsifiable
  check: golden vector G49 (unauthenticated KEV RCE on an ancillary, segmented box) was
  panel-split and adjudicated *disruptive* — the panel's treatment is consistent with a
  hard serious-band floor on KEV (`internal/scoring/pain/calibration/CALIBRATION.md`,
  adjudications).
- **Relaxation to N2 at validated-only compounded credit >= 0.50 (the credit policy,
  tightened by the validated-only rule).** Judgment, recorded at the 2026-08-23 risk-equation delta
  review: relaxing the floor of an actively-exploited finding is a strong action, so
  it takes strong evidence. The validated-only rule made the bar a single figure — the **validated-only
  compounded credit** (compounding only the human-approved, non-KSI countermeasures)
  must itself clear 0.50; the earlier form (full credit >= 0.50 paired with a
  "was anything approved" bool) was launderable and is retired. Below the bar the
  floor holds. The N2 bottom encodes "never minimal while actively exploited".
  CALIBRATION.md lists both credit-policy constants explicitly as "author judgment, not
  calibrated".
- **+0.25 ransomware.** The smallest step unit in the signal table. Rationale: by the
  time this signal fires, the KEV floor already carries most of the response; the offset
  only differentiates ransomware-associated KEVs above plain KEVs. A larger value would
  double-carry evidence the floor already acted on. Judgment.
- **Review cadence:** any offset or predicate edit on the enabled signals trips the
  calibration envelope on pain tenants; the credit-policy constants are
  flagged in CALIBRATION.md as assessor-reviewable alongside the other uncalibrated
  magnitudes. No scheduled recalibration exists for the floor itself; it is a policy
  stance, reviewed when FedRAMP or KEV practice changes.

## Orthogonality

- **EPSS-top-5% (+0.5).** Owned by `exploitability.md` (likelihood evidence). A KEV
  finding frequently also sits in the top EPSS percentiles, so a finding can collect the
  EPSS offset *and* the KEV floor. This is a designed stack of two different evidence
  kinds (forecast + confirmation), not the same signal twice: the split rule is
  "exploitability owns likelihood, known-threats owns confirmed use", each signal counted
  once, and the boundary is stated identically in both dossiers.
- **KEV → exploitability inference.** `InferExploitability`
  (`internal/ingestion/inference.go`) returns true on KEV membership. That feeds
  `is_exploitable` (deadline categories, inference surfaces), not any seeded scoring
  offset, so the score counts KEV once (the floor). Designed shared input, disclosed in
  both dossiers.
- **Ransomware vs KEV.** Strict subset by construction (the flag lives on KEV entries).
  No double-count: the floor is a clamp (no scalar movement) and the +0.25 is scalar
  movement; they compose rather than repeat.
- **Ransomware asset fact.** The proximate detector aggregates
  `has_ransomware_campaign` per asset (`internal/proximate/detector.go`), but **no
  seeded proximate signal reads it** — the fact exists for custom signals. A tenant
  authoring one would count ransomware twice; flagged in `proximate.md` as well.
- **KEV due date / SLA machinery.** `kev_due_date` drives remediation deadlines, a
  response-time consequence, not a second rating input.
- **Countermeasure credit (Round 4 / pain credit).** The credit interacts with this
  factor only through the designed relaxation; it cannot erase the N2 bottom.

Designed exceptions named: EPSS+KEV stacking (two evidence kinds), KEV feeding the
exploitability inference (non-scoring), ransomware stacking above the floor.

## Composition

- **Round/lane:** the ransomware signal sits in Round 3 (Exploitability lane; the
  seeded signal table is shared). The KEV floor sits **outside the rounds**: it is
  applied to the runner's output (`ApplyKEVFloor` after threshold mapping on the
  adjusted_cvss path; inside `RatePain` after the ceiling on the pain path).
- **What it can move:** the floor moves the N rating up to N4 (or holds it); the
  ransomware offset moves the scalar by +0.25. KEV membership additionally unlocks N5
  under the cap.
- **What it cannot move:** the floor never lowers a rating; the ransomware offset alone
  cannot cross a band by itself; neither touches the SLA window directly (deadlines key
  off rating category and KEV due date through separate machinery).
- **Invariant — the credit relaxation moves the severity word / N-rating
  only, never the deadline.** The relaxation lowers the floored N-rating (down to the N2
  bottom); it does not touch the remediation-deadline matrix, which has been
  **impact-agnostic by design** (the matrix reads `(N-rating, exploit category)` and
  consults no system-impact axis). The KEV deadline lanes — the CISA-`dueDate` obligation
  (VDR-TFR-KEV) and the IRV/NIRV column selection — are driven by KEV membership and
  reachability, not by countermeasure credit, so no amount of credit relaxes a KEV
  finding's deadline. Word and deadline are separate axes: credit can soften the word,
  never the clock.
- **Score-moving vs inert:** both mechanisms are **live** for every tenant. Since
  the floor-profile change the floor's enforcement is profile-gated: it requires an enabled `IsFloor`
  signal to resolve a floor at all. The default profile ships one (N4), so out of the
  box every tenant behaves exactly as before — but the floor is now a tenant lever
  (see Disclosed limits).

## Code alignment

Checked 2026-09-09 against the live tree (post-merge):

- `internal/service/risk_profile_defaults.go` — "KEV floor" (offset 0.0, IsFloor,
  FloorRating N4) and "Ransomware campaign" (+0.25) seeds. Match.
- `internal/scoring/calculator/nrating.go` — `ResolveKEVFloor` (max over enabled
  IsFloor signals, N4 default, unknown value fails toward N4), `ApplyKEVFloor`
  (resolved-floor clamp), `capUnevidencedN5` (KEV as N5 evidence). Match.
- `internal/scoring/calculator/rounds.go` — `RatePain` (resolved floor, N2 relaxed
  floor absolute, validated-credit gate), `applyPredicateRound` (floor signals emit
  trace only). Match.
- `internal/scoring/calculator/pain_credit.go` — `MinFloorRelaxCredit = 0.50`. Match.
  The approval gate (2026-09-23) adds `MaxSelfServeCredit = 0.50` and
  `PainCredit.EffectiveFraction` (the approval-gated credit the recalculation
  applies); the KEV floor gate here is unchanged — it still reads the
  validated-only figure. Match.
- `internal/repository/risk_analysis.go` — ransomware truthiness
  (`NOT IN ('', 'Unknown')`). Match.
- `internal/service/kev.go` / `internal/scheduler/kev_handler.go` / migration
  `000027` — CISA URL, daily 02:00 UTC global schedule. Match.
- **Closed divergence (2026-09-10):** the previously-inert `IsFloor` /
  `FloorRating` fields are now read by the clamp via `ResolveKEVFloor`. The old
  fail-safe property (the floor could not be configured away) is deliberately traded
  for honest configurability; the new lever and its guards are documented under
  Disclosed limits. One residual: the ingestion-time provisional rating still
  hardcodes N4-on-KEV (`internal/ingestion/processor.go`) and diverges transiently
  from a non-default resolved floor until the authoritative recompute.

## External positioning

- **KEV practice** (CISA Known Exploited Vulnerabilities catalog,
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog; BOD 22-01,
  https://www.cisa.gov/news-events/directives/bod-22-01-reducing-significant-risk-known-exploited-vulnerabilities):
  KEV listing requires reliable evidence of active exploitation and drives mandatory,
  score-independent remediation for federal agencies. VER **matches** this posture: the
  floor is score-independent (a clamp, not an offset), and `kev_due_date` carries the
  deadline dimension. The ransomware flag maps directly to CISA's
  `knownRansomwareCampaignUse` field.
- **SSVC** (CISA SSVC guide, https://www.cisa.gov/ssvc; CERT/CC,
  https://certcc.github.io/SSVC/): SSVC's *Exploitation: active* decision value is the
  same evidence class as KEV membership, and active exploitation pushes SSVC decisions
  toward its highest actions. VER's N4 floor is the rating-scale analogue of that
  behavior. **Match** in structure; VER expresses it as a rating floor rather than a
  decision tree.
- **EPSS** (FIRST.org, https://www.first.org/epss/model): explicitly a *prediction* of
  exploitation activity, and FIRST's own guidance positions EPSS as complementary to
  confirmed-exploitation lists like KEV. VER encodes exactly that complement: EPSS under
  Exploitability (likelihood), KEV/ransomware here (confirmation). **Match** with the
  published methodology's self-description.
- **CVSS** (FIRST.org): CVSS v3.1 carries threat evidence only in the optional Temporal
  group (Exploit Code Maturity), and CVSS v4.0 in the Threat metric group (E), which
  most scanner feeds do not populate
  (https://www.first.org/cvss/v4.0/specification-document). VER **diverges** by
  carrying threat evidence in dedicated signals and a floor instead of temporal/threat
  metric adjustments. Rationale: scanner data reliably supplies base metrics only, and a
  floor is auditable per finding where a blended temporal score is not.

## Disclosed limits

1. **"Known threats" currently means CISA KEV + its ransomware flag, nothing more.** No
   actor-attribution feeds, no sector-targeting intelligence, no non-CISA exploitation
   sources (commercial threat intel, vendor advisories) are consulted. The FedRAMP
   wording ("how might already known threats leverage the vulnerability") invites a
   richer treatment than membership tests. **Roadmap, not shipped:** a broader
   known-threats category beyond KEV alone is planned; the scheduler's job-type history
   (integration job types added and later removed in migrations `000031`/`000038`)
   shows earlier scaffolding for additional threat-intel integrations that was
   deliberately removed rather than shipped half-wired. Nothing beyond KEV/EPSS is live
   today, and this dossier claims nothing else.
2. **Catalog staleness window.** A CVE newly added to CISA's catalog is unscored as KEV
   for up to ~24 hours (daily 02:00 UTC sync). CVEs missing from the feed (rare CISA
   removals) persist until the next sync reconciliation.
3. **KEV is US-government-curated and conservative.** Real-world exploited
   vulnerabilities absent from KEV receive no floor; the EPSS signal (exploitability)
   is the only backstop.
4. **The ransomware truthiness rule is string-based** (`NOT IN ('', 'Unknown')`). A
   CISA vocabulary change would silently change signal behavior.
5. **The floor is a tenant lever since the floor-profile change — one admin edit moves every KEV
   finding.** Setting `IsFloor=false`, disabling or deleting the KEV signal removes
   the floor tenant-wide; adding an enabled `IsFloor` signal with `FloorRating: N5`
   clamps every KEV finding to N5. Each mutation auto-triggers a full tenant
   recalculation. On the pain path the calibration envelope fails such a
   recalc closed (the envelope hashes IsFloor and FloorRating); on the adjusted_cvss
   path no envelope guard exists, so the change takes effect without a
   recalculation refusal. Since 2026-09-19 every signal create,
   update and delete writes a general audit entry with its before and after
   values, and a mutation that moves the KEV floor also writes a
   `kev_floor_changed` entry. `FloorRating` is a Postgres enum (`N1..N5`), so malformed values cannot
   persist; an unrecognized in-memory value fails toward N4.
6. **All magnitudes are judgment** — the floor level, the relaxation bar, and the
   +0.25 offset. The calibration record covers none of them.
7. **Sync/backfill interleave window.** Between the KEV catalog sync landing a new
   entry and the next recalculation of an affected finding, the ransomware signal
   can fire without the floor being applied yet (one-recalc window). The state
   self-heals on the next recalculation; no lasting divergence.
8. **Group view.** The group-context rater (the read-only "affected
   asset groups" view) carries the CVE's real KEV, ransomware-campaign and
   live EPSS facts. Before the group-view parity work it hardwired ransomware=false and EPSS=nil,
   so a tenant-authored Round-3 signal on either fact matched per finding but
   never in the group view. It reads them through the same joins as the
   recalc load: the non-delisted KEV row with the shared
   `ransomwareCampaignKnownSQL` predicate, and the latest `epss_history`
   percentile, falling back to the `epss_scores` snapshot. The floor is
   resolved from the same profile signals. The one deliberate known-threat
   divergence is floor relaxation. The group view carries no countermeasure
   credit, so the KEV floor never relaxes there, and a KEV finding with a
   validated 60% credit can rate N2 per finding and N4 in the group view. The
   full field-by-field disposition is in the exploitability dossier's "Group
   view" limit.

## Alternates considered

- **An N5 floor instead of N4**: evaluated (Derivation) and rejected — KEV listing alone
  does not establish multi-agency catastrophic impact, so N5 stays evidence-gated under
  the unevidenced-N5 cap.
- **A large additive offset instead of a rating floor**: rejected — an offset can be
  netted away by discounts; the design intent is a refusal to rate an actively-exploited
  finding low, which only a clamp expresses.
- **EPSS-only ranking as the confirmed-use carrier**: rejected by the division-of-labor
  rule — EPSS is forecast (likelihood, owned by exploitability), KEV/ransomware is
  confirmation; conflating them would count one evidence kind as two.
- **Broader threat-intel sources** (actor attribution, sector-targeting, commercial TI,
  public-PoC feeds): considered as roadmap; earlier scaffolding for extra threat-intel
  integrations was deliberately **removed rather than shipped half-wired** (Disclosed
  limits #1). Deferred, not ticketed to a build.
- **SSVC Exploitation: active** and **FIRST's KEV/EPSS complementarity**: matched
  (External positioning) — VER's N4 floor is the rating-scale analogue of SSVC's
  jump-on-active behavior.
- **A learned/ML known-threats model** was **not formally evaluated**: the KEV and
  ransomware signals are membership tests against a US-government-curated catalog, chosen
  for per-finding auditability over a modeled propensity. No structural alternate here is
  queued, and no magnitude-fitting work is owed: the offset magnitudes stay
  **justified** by decision (recorded in the dossier README's
  "Offset-magnitude grounding decision", with its reopen triggers).

## Classification justification

**Justified**, all layers. The KEV floor (N4), the relaxation policy (N2 bottom,
credit >= 0.50 + validated countermeasure), and the ransomware offset (+0.25) are
author-judgment policy stances with stated rationales, external anchors (BOD 22-01,
SSVC's Exploitation point, FIRST's own EPSS/KEV complementarity), falsifiable checks
(golden vector G49's adjudication; the envelope guard freezing the signal table on pain
tenants; `TestCountermeasureCredit_GoldenScenarios` pinning the credit path), and
review cadences. `internal/scoring/pain/calibration/CALIBRATION.md` names the credit
constants "author judgment, not calibrated" explicitly, and nothing in this factor is
presented as calibrated.
