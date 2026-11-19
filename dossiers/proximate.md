# Factor dossier: Proximate Vulnerabilities (VER-EVA-EFA)

Classification: **justified** (all layers; no proximate constant is calibrated)

## Definition

FedRAMP wording (rule VER-EVA-EFA, formerly FRR-VDR-10, FedRAMP Consolidated Rules for
2026, "Vulnerability Evaluation and Reporting"):

> "Providers SHOULD consider at least the following factors when considering the context
> of the cloud service offering to evaluate detected vulnerabilities: […]
> Proximate Vulnerabilities: How does this vulnerability interact with previously
> detected vulnerabilities, especially partially or fully mitigated vulnerabilities?"

VER's operational reading: a finding is more dangerous when it does not stand alone.
VER models "interaction with previously detected vulnerabilities" as co-location
evidence on the same asset: many other serious open findings (density), a chained attack
path (remote code execution plus local privilege escalation on one asset), or a cluster
of CVEs against one product build. Each signal maps to the definition:

- **Co-located High+ density** — direct: the finding sits among previously detected,
  still-open high-severity findings; an attacker who lands anywhere on the asset has
  alternatives and pivots.
- **CWE pair (RCE + LPE)** — the chained-attack-path case of "interaction": an RCE
  neighbor turns a local privilege escalation into remote root, and vice versa. This is
  the strongest interaction the definition describes. Since 2026-09-17 the
  pair only mints when its members are qualified — both clear a medium severity floor
  and the RCE member is network-reachable (AV:N) — see the +0.5 entry under Derivation.
- **Product-family cluster** — three or more CVEs against the same product@version is
  evidence of a soft target where exploits compose and patching one CVE leaves peers.
- **Stale asset** (disabled) — the weakest mapping: an asset outside its rescan window
  has *unknown* neighbors, so the interaction term cannot be trusted low. Shipped
  disabled; listed for completeness.

The "especially partially or fully mitigated vulnerabilities" clause **is modeled since
2026-09-14, by the scoring owner's decision**: the detector's neighbor set widens from
open-only to open + mitigated-but-present findings. See Data source and Disclosed
limits (the limit is now resolved, not open).

## Data source

- **Inputs:** the tenant's open findings, loaded by
  `RiskAnalysisRepository.GetVulnerabilityDataForTenant`
  (`internal/repository/risk_analysis.go`), filtered to open dispositions
  (`models.OpenDispositionStrings`). Per finding: severity, CWE, product name/version,
  the raw CVSS vector (the pair-qualification input), ransomware flag, staleness.
- **Mitigated-but-present neighbors (2026-09-14):** a SECOND, disposition-scoped
  query, `RiskAnalysisRepository.GetMitigatedProximateFindingsForTenant`
  (`internal/repository/risk_analysis.go`), returns findings whose disposition is
  `models.DispositionMitigated` -- present on an asset (still a row in
  `vdr.asset_vulnerabilities`) but excluded from `models.OpenDispositions` and therefore
  never returned by `GetVulnerabilityDataForTenant`. `models.DispositionMitigated` is the
  codebase's only bucket for "partially or fully mitigated": a countermeasure applied to a
  finding that stays disposition=open needs no separate handling here, because it is
  already open and already reaches the first query. The two feeds are merged into one
  `proximate.Finding` slice in `applyAdjustedCVSSPipeline`
  (`internal/service/risk_analysis.go`) before `proximate.ComputeAssetFacts` runs, so both
  contribute to the SAME asset-level facts; they are never merged into the scoring input
  (`vulns`), so a mitigated finding is never itself scored (`models.OpenDispositions`
  still governs what gets rated -- unchanged by the neighbor-set widening). The CWE-neutralization
  fence (below) is re-applied to this second feed independently, since it bypasses
  `neutralizeEnrichmentUnlessPain` entirely.
- **Aggregation:** `proximate.ComputeAssetFacts` (`internal/proximate/detector.go`)
  groups findings by asset and emits per-asset facts the round runner exposes to CEL as
  `asset.*`: `high_severity_density` (count of **distinct vulnerabilities** with severity
  critical or high, counting `vdr.vulnerabilities.id`, not per-port finding
   rows), `has_rce_plus_lpe` (RCE CWE set: CWE-78, 89, 94, 77, 787, 119, 416, plus the
   primary-CWE fix additions 502, 917, 434; LPE set:
   CWE-269, 264, 732, 274; true when the asset has at least one QUALIFIED member of each
  — the pair-qualification fix: both members clear the medium severity floor and the RCE member's CVSS
  vector parses to AV:N; an empty/unknown severity or an absent/unparseable vector
  fails closed), and
  `product_family_cluster_size` (largest count of **distinct vulnerabilities** sharing one
  product@version family key). The count-thresholded signals count distinct
  vulnerability IDs so one vulnerability present on several ports counts once (the
  `asset_vulnerabilities` unique index includes port). The cluster family key case-folds
  both product name and version, and rows lacking either product name or version are
  excluded from family formation.
- **CWE provenance:** `vdr.vulnerabilities.cwe` is populated by the NVD enrichment sync
  (`internal/repository/cve_metadata_repo.go`, `primary_cwe` from `vdr.cve_metadata`,
  migration 000079). The scoring fence (`neutralizeEnrichmentUnlessPain` in
  `internal/service/risk_analysis.go`) zeroes CWE/CAPEC on the scoring slice for every
  tenant **not** on the post-cutover pain path, so `has_rce_plus_lpe` can fire only for
  pain-mode tenants.
- **Product detail:** populated for AWS Inspector findings from the finding's vulnerable
  package; empty for sources without package-level detail, in which case the cluster
  signal cannot fire.
- **Staleness:** computed per asset in `internal/service/risk_analysis.go`
  (`isAssetStale` against the per-class drift window,
  `internal/scheduler.LookupDriftWindow`); feeds the disabled signal only.
- **Freshness:** facts are recomputed on every risk recalculation (change-triggered and
  nightly per tenant), so they are as fresh as the finding set itself.

## Formula

Round 5 (Proximate) evaluates each enabled signal's boolean CEL predicate against the
asset facts and adds the signal's offset to the adjusted scalar. Seeds
(`service.FedRAMP20xDefaults`, `ProximateSignals` block in
`internal/service/risk_profile_defaults.go`):

| Signal | Predicate | Offset | Cap | Enabled | Confidence |
|---|---|---|---|---|---|
| Co-located High+ density | `asset.high_severity_density >= 5` | **+0.25** | 1.0 (declared; see Code alignment) | yes | Medium |
| CWE pair (RCE + LPE) | `asset.has_rce_plus_lpe == true` | **+0.5** | none | yes | Medium |
| Product-family cluster | `asset.product_family_cluster_size >= 3` | **+0.25** | none | yes | Medium |
| Stale asset (drift window exceeded) | `asset.is_stale == true` | **+0.25** (placeholder) | none | **no** | Medium |

Mechanics: Round 5 shares the predicate evaluator with Round 3
(`proximateAsPredicate` + `applyPredicateRound`,
`internal/scoring/calculator/rounds.go`). Each signal fires at most once per finding
(boolean predicate), the offsets are additive and flat (not severity-scaled;
`ScaleRoleOffset` covers only Rounds 1/2), and the maximum enabled sum is **+1.0**,
which is exactly this factor's own contribution to `pain.MaxImpactScalar`
(`internal/scoring/pain/policy.go`). The denominator itself is no longer 16.0: the
refinement campaign's U8 stage (2026-09-10) added a fifth additive term — the
base-independent cross-tenant data-access impact (+5.0), gated on a declared
`finding_class` of `cross_tenant_access` plus a High confidentiality requirement,
a data-access-fact evidence class unrelated to proximate context — raising
`MaxImpactScalar` to **21.0** (16.0 + 5.0). This factor's own budgeted contribution
is unchanged at +1.0. Unlike `MisconfigImpact`, the cross-tenant term is not
gated mutually exclusive with the proximate signals by construction (its gate
reads `finding_class` and classification ConfReq, neither of which any proximate
predicate reads), so a finding can in principle carry both; no golden or quadrant
vector exercises that combination today (see Orthogonality).

Every seeded proximate signal carries `Confidence: models.OffsetConfidenceMedium` in
code — the platform's own grade that these derivations are heuristic, one step below
the High grade on the CVSS-derived exploitability signals.

## Derivation

Every proximate magnitude is **author judgment**. None is calibrated.

- **+0.25 density, threshold >= 5.** Rationale: a quarter of the half-band unit used
  elsewhere; co-location is corroborating context, not primary evidence about the
  finding itself, so it gets the smallest step. The threshold 5 draws the line at
  "clearly a bad neighborhood" rather than the 2-3 findings a normal asset accumulates.
  The count is 5 **distinct** high/critical vulnerabilities **excluding the scored
  finding's own** (exclude-self N-1 semantics; five distinct high+
  neighbors -- see Orthogonality). Alternatives:
  scaling the offset with the count (rejected for v1: unbounded and uncalibratable), a
  lower threshold of 3 (rejected: fires on too much of a typical fleet to discriminate).
- **+0.5 CWE pair.** The strongest proximate evidence gets the largest offset: a
  concrete chained path to remote root is qualitatively different from raw density.
  Falsifiable check: golden vectors G87-G90 exercise this signal through the real
  pipeline and were blind-labeled unanimously by the four-lens panel
  (`internal/scoring/pain/calibration/CALIBRATION.md`). G90 (adjusted 16.0, unchanged
  by U8 — it carries no cross-tenant class) realized the pre-U8 16.0 maximum exactly;
  under the current 21.0 denominator it normalizes to 0.7619 and no longer saturates
  the scale. No vector in the committed golden or quadrant sets realizes the new 21.0
  maximum — that would require a finding to stack a fully-saturated CVSS-10 base and
  every Round 1/2/3/5 offset (G90's shape) with the U8 cross-tenant term on top, and
  the two cross-tenant exemplars (G125 adjusted 13.30, G126 adjusted 10.88) are not
  built to G90's saturation shape. 21.0 remains the calculator's theoretical ceiling,
  unrealized by any committed vector. The labels validate that the *resulting words*
  are acceptable with this offset in place; they do not fit the 0.5 itself.

  **Member qualification (2026-09-17).** CWE presence alone no longer mints
  the pair: an info-severity CWE-732 configuration finding plus a low AV:L CWE-787
  used to mint the full +0.5 (risk-equation factor walkthrough F6.2,
  adjudicated by the scoring owner
  2026-09-10). A member now qualifies only when it clears a **medium severity floor**
  — a low or info member is too weak to evidence a real chain — and the RCE member
  must additionally be **network-reachable**: its CVSS vector must parse to AV:N,
  because the signal's story is a chained path to *remote* root and a local attack
  vector prices no remote entry point (exposure context is already scored in Rounds
  1/2). Both checks fail closed: an empty or unknown severity never qualifies a
  member, and an absent or unparseable vector never qualifies the RCE member. The
  rule lives inside `hasRCEPlusLPE` (`internal/proximate/detector.go`), so the
  open-findings feed and the mitigated-neighbor feed qualify identically; the
  seeded signal's offset, predicate, and cap are untouched, so the
  calibration envelope is not tripped and no recalibration is owed.
  The golden set is unaffected by construction: the calibration harness
  (`cmd/vdr-calibrate/harness.go`) injects `has_rce_plus_lpe` into the asset-fact map
  directly and never runs `proximate.ComputeAssetFacts`, so G87-G90 keep firing with
  their calibrated scalars byte-identical. The qualification matrix is pinned in
  `TestComputeAssetFacts_RCEPlusLPE_Qualification` and end-to-end (PAIN mode) in
  `TestRecalculateForTenant_UnqualifiedCWEPairDoesNotFireUnderPain` /
  `TestRecalculateForTenant_HasRCEPlusLPEFiresUnderPainWhenCWEPopulated`. Alternatives
  rejected: a high floor (medium+medium chains are real; the ticket names only the
  info+low shape as pathological), an attack-vector requirement WITHOUT the severity
  floor (an info CWE-732 plus a high AV:L CWE-787 would keep minting), and pushing the
  rule into the CEL predicate (that would change hashed predicate text and trip the
  calibration envelope for no calibration benefit).
- **+0.25 cluster, threshold >= 3.** Same quarter-step logic as density; 3 distinct
  vulnerabilities on one product@version is the smallest count that reads as a pattern
  rather than a coincidence. The count excludes the scored finding's own vulnerability
  (exclude-self N-1 semantics -- the cluster count switched WITH the density
  count at the batch sign-off, keeping the two count-thresholded signals consistent
  per the counting fix's rationale), so the threshold means three distinct sibling
  vulnerabilities in the family. Judgment.
- **+0.25 stale-asset placeholder.** Explicitly uncalibrated; ships disabled and is
  excluded from `MaxImpactScalar`. Enabling it raises the realizable maximum and reopens
  the calibration record (CALIBRATION.md reopen conditions). It is enabled, if at all,
  at the single pre-GA cutover with a calibrated value.
- **Cap 1.0 on density.** Bound on the signal's final contributed offset, enforced on
  the scoring path since the per-signal cap (negative caps rejected at validation). Judgment
  value; with today's boolean signals (each fires at most once, max +0.5) it cannot
  bind, but it is load-bearing for any tenant-authored larger signal. Whether the cap
  should act per asset rather than per signal-per-finding is a registered
  whole-equation review question.
- **Review cadence:** pre-GA cutover (stale-asset), and any offset/predicate edit on an
  enabled signal trips the calibration envelope (which hashes proximate
  offsets, caps, and predicate text — `internal/service/calibration_envelope.go`).

## Orthogonality

The central question for this factor: is proximate co-location evidence a double-count
of severity already scored elsewhere? Walked layer by layer:

- **The finding's own severity (CVSS base).** No double-count by construction for the
  pair signal: it is a property of the *set* of findings on the asset, not of the
  scored finding. Both count-thresholded signals use **exclude-self (N-1) semantics,
  consistently and by design** (landed 2026-09-14;
  direction decided by the scoring owner, 2026-09-13): each
  count is taken over the asset finding set MINUS the scored finding's own
  vulnerability, evaluated per scored finding via `AssetFacts.ForFinding`
  (`internal/proximate/detector.go`). The density threshold `>= 5` therefore means
  **five distinct high/critical neighbors** (a sole high finding on an asset now reads
  density 0, previously impossible), and the cluster threshold `>= 3` means **three
  distinct sibling vulnerabilities in the same product@version family**. The cluster
  count switched WITH the density count (the open sub-decision, settled at the
  batch sign-off) so the two signals stay deliberately consistent. The
  subtraction is distinct-aware (a multi-port vulnerability was counted once and is
  subtracted once) and the cluster fact is recomputed as the largest family AFTER
  removal, never a blind decrement. The offsets never scale with the scored finding's
  severity, so a finding's own severity is priced once (in the base) and its
  neighborhood once (here) -- the signals now read as pure neighborhood evidence.
  **Counting basis (unchanged):** both signals count **distinct
  vulnerability IDs** (`vdr.vulnerabilities.id`), not finding rows. The
  `asset_vulnerabilities` unique index includes port, so before the counting fix one
  vulnerability present on several ports multiplied into the counts (one High on 5 ports
  satisfied the density threshold alone, and one CVE on 3 ports formed a "cluster"); it
  now contributes exactly one to each count.
- **Asset classification (Round 1) and exposure tier (Round 2).** Those price what the
  asset *is* and where it sits; proximate prices what else is *wrong* with it. Different
  inputs (classification/tier assignments vs the finding set). A critical asset with
  many findings legitimately collects both — that is the designed reading of the FedRAMP
  factor list, which names Criticality and Proximate Vulnerabilities separately.
- **Exploitability signals (Round 3).** Round 3 reads the scored finding's own CVE-level
  facts (vector, EPSS, KEV, ransomware); Round 5 reads asset-level aggregates. The
  ransomware flag appears in both worlds: it is a Round-3 *vuln* signal (+0.25, owned by
  `known-threats.md`), and the detector also aggregates `has_ransomware_campaign` as an
  asset fact — but **no seeded proximate signal reads that fact**, so it is not counted
  twice by default. A tenant authoring a custom proximate signal on
  `asset.has_ransomware_campaign` would introduce a deliberate second count; flagged
  here so that choice is made knowingly.
- **Within Round 5.** The three enabled signals can all fire on one finding (a dense
  asset with an RCE+LPE pair among clustered product CVEs): +1.0 total. Designed
  stacking; it is the budgeted proximate maximum in the calibration denominator.
- **The legacy calculator's asset rollup.** The legacy weighted-deduction engine
  aggregates per-asset counts at the asset/group score level; the round runner's
  proximate signals act on per-finding ratings. The two engines coexist but do not feed
  each other's numbers.

Designed exceptions named: density + classification stacking (per the factor list), and
intra-round stacking to +1.0.

## Composition

- **Round/lane:** Round 5 (`RiskRoundKindProximate`), last offset-contributing round in
  `RoundRunner.Run` (`internal/scoring/calculator/rounds.go`); Round 4
  (Countermeasures) contributes no scalar offset in the runner.
- **What it can move:** the adjusted scalar by up to +1.0, and through it the N rating /
  pain word. Only inflationary: no seeded proximate signal carries a negative offset.
- **What it cannot move:** the KEV floor, the SLA window (impact-agnostic), and it
  cannot manufacture N5 on its own (the unevidenced-N5 cap in
  `internal/scoring/calculator/nrating.go` holds N5 back without KEV, observed
  reachability, or a raw-critical base).
- **Score-moving vs inert, per signal:** density and cluster are **live** for all
  tenants (their facts derive from severity words and Inspector package detail). The
  CWE pair is **live only on pain-mode tenants** — the fence zeroes CWE for
  everyone else, so on the adjusted_cvss path every live tenant runs today,
  `has_rce_plus_lpe` is structurally starved. Stale-asset is **inert**
  (`Enabled=false`).
- **Score movement from the neighbor-set widening (2026-09-14).** Widening the neighbor set to
  mitigated-but-present findings can only ever RAISE density and cluster counts (never
  lower them: mitigated findings are additive neighbors, never removed from the open
  side), so it can only move an open finding's density/cluster signal from not-firing to
  firing, never the reverse. Only open findings on an asset that also carries at least
  one `disposition=mitigated` finding can move; a tenant with no mitigated findings sees
  no change at all. The CWE-pair signal is unaffected on adjusted_cvss tenants (CWE is
  fenced to "" on both feeds) and, on pain-mode tenants, gains a mitigated finding as a
  legitimate pairing candidate for the first time.

## Code alignment

Checked 2026-09-10 against the live tree (post the merges); the neighbor-set
widening below was added 2026-09-14 and does not touch any of the signals,
offsets, predicates, or caps this section otherwise describes:

- `internal/repository/risk_analysis.go` — `GetMitigatedProximateFindingsForTenant`
  (the neighbor-set widening): a second, disposition-scoped query (`av.disposition::text = $2`, bound to
  `models.DispositionMitigated`; never the `GetVulnerabilityDataForTenant` open-set
  `ANY($n)` pattern), returning `[]proximate.Finding` directly. `internal/service/
  risk_analysis.go` — `applyAdjustedCVSSPipeline` merges its result into
  `proximateFindings` only, re-applies the CWE fence per-item (this feed bypasses
  `neutralizeEnrichmentUnlessPain`), and fails open (logs, proceeds with the open-only
  neighbor set) on a read error. The scoring loop (`for i := range vulns`) is untouched
  and iterates only the original `vulns` slice, so a mitigated finding can never reach
  `AssetVulnerabilityRater.UpdateImpactRating`.
- `internal/service/risk_profile_defaults.go` — `ProximateSignals` block: four signals,
  offsets, predicates, cap, enabled flags, Medium confidence as tabulated. Match.
- `internal/scoring/calculator/rounds.go` — `proximateAsPredicate`,
  `applyPredicateRound`: shared evaluator, flat offsets. Match. The two divergences an
  earlier revision recorded here are resolved: `CapOffset` is now enforced on the
  scoring path (the per-signal cap: bounds a signal's final contributed offset per finding;
  negative caps rejected at validation), and the stale `VulnerabilityData.CWE`
  comment was corrected.
- `internal/proximate/detector.go` — `ComputeAssetFacts`, `countHighSeverity`,
  `hasRCEPlusLPE`, `largestProductFamilyCluster`: aggregation shape as described.
  Divergences 1 and 3 from the 2026-09-09 walkthrough (factor F6) are **resolved by
  the counting fix**; Divergence 2 is **resolved by the primary-CWE fix**.
- **Divergence 1 — RESOLVED: counts now measure distinct vulnerabilities,
  not rows.** Both count-thresholded signals previously iterated finding rows, and the
  `asset_vulnerabilities` unique index includes port: one High-severity vulnerability
  on 5 ports satisfied the density threshold by itself, and one CVE on 3 ports formed a
  "cluster". `countHighSeverity` and `largestProductFamilyCluster` now count distinct
  `Finding.VulnerabilityID` (`vdr.vulnerabilities.id`) values, so a multi-port
  vulnerability counts once. Self-inclusion is the live behavior: both counts include
  the scored finding's own vulnerability (the counts are over the whole asset finding
  set) — but it is no longer the settled end state; the decided, fenced switch to
  exclude-self (N-1) semantics is stated in Orthogonality above (2026-09-13).
- **Divergence 2 — RESOLVED: `primary_cwe` now prefers NVD's Primary
  designation, and the RCE set is extended.** The enrichment previously stored the
  first weakness in NVD's JSON array; Secondary and CNA entries often lead it. The
  stored value is now the first valid CWE carried by the weakness entry NVD designates
  "Primary" (`internal/integrations/nvd/client.go`); when no Primary entry carries a
  valid CWE, extraction falls back to the first listed CWE — the earlier behavior
  — and the fallback is disclosed: a per-window count surfaces in the NVD sync logs
  (`internal/service/nvd_sync.go`) and in the adapter's `SyncResult.Notes`. And the
  pair signal's RCE-side CWE set now includes CWE-502, CWE-917, and CWE-434, so
  expression-language-injection (the Log4Shell class) and deserialization RCEs can
  fire it.
- **Divergence 3 — RESOLVED: cluster-key normalization is now symmetric.**
  The cluster family key case-folds both product name and version (version previously
  compared case-sensitive while product name did not), and rows lacking either product
  name or version are excluded from family formation, so name-only package data can no
  longer form a cross-version family. Limit 4 below now holds as stated.

## External positioning

- **CVSS** (FIRST.org): CVSS v3.1 has no proximate or chaining metric in the base
  score. The CVSS v3.1 User Guide (https://www.first.org/cvss/v3.1/user-guide,
  "Scoring Vulnerabilities in Software Libraries" / vulnerability-chaining guidance)
  treats chained scoring as an analyst exercise outside the standard formula. VER
  **diverges by adding structure CVSS does not have**, because the FedRAMP factor list
  requires the interaction to be considered; the CWE-pair signal is a mechanized,
  narrow version of CVSS's manual chaining guidance.
- **SSVC** (CISA SSVC guide, https://www.cisa.gov/ssvc; CERT/CC,
  https://certcc.github.io/SSVC/): no decision point covers co-located or interacting
  vulnerabilities. Automatability's consideration of exploit chaining steps is the
  nearest concept. Positioned honestly as beyond-SSVC.
- **EPSS** (https://www.first.org/epss/model): strictly per-CVE; no co-location or
  environment input. No overlap.
- **KEV practice** (CISA): per-CVE catalog; no interaction dimension. No overlap.

This factor is where VER is furthest ahead of the public frameworks, and therefore also
where the constants rest most fully on judgment. Both facts are stated plainly.

## Alternates considered

- **Scaling the density offset with the count** (instead of a flat +0.25 above a
  threshold): evaluated (Derivation) and rejected for v1 as unbounded and uncalibratable.
- **A lower density threshold of 3**: rejected — it fires on too much of a typical fleet
  to discriminate; 5 draws the line at "clearly a bad neighborhood".
- **A per-asset Round-5 contribution budget** (instead of the current per-signal /
  per-finding cap): a **registered whole-equation review question**, not yet built — this
  is the queued "per-asset proximate budget" structural alternate, and the fan-out
  amplification it would bound is disclosed below (Disclosed limits #6).
- **CVSS manual vulnerability-chaining guidance**: the CVSS v3.1 User Guide treats
  chaining as an analyst exercise outside the formula; VER mechanizes a narrow slice of it
  (the CWE-pair signal) rather than leaving it manual (External positioning).
- **SSVC decision points, EPSS-only ranking, and a learned/ML co-location model** were
  **not formally evaluated** as sources: no SSVC decision point, EPSS field, or KEV entry
  carries a co-location or interaction dimension (External positioning), so there was no
  external signal to adopt or a labeled interaction set to train on. The shipped signals
  derive from the tenant's own open-finding set, and the Phase B panel is the
  discriminating experiment for whether the per-asset budget is needed.

## Disclosed limits

1. **Mitigated-vulnerability interaction — RESOLVED (2026-09-14).** The FedRAMP
   definition calls out interaction "especially [with] partially or fully mitigated
   vulnerabilities". VER's facts now derive from open findings PLUS findings whose
   disposition is `models.DispositionMitigated` (present-but-mitigated), fetched by the
   dedicated `GetMitigatedProximateFindingsForTenant` query and merged into the same
   per-asset fact computation (see Data source). Scope note: the only disposition widened
   to is `mitigated` — a countermeasure-covered finding that stays `open` was already
   included via the open-findings feed, so it needed no separate handling. A "recurring"
   remediated finding is not a stable disposition in this codebase (the auto-reopen
   reconciler moves it back to `open` on reappearance,
   `models.IsAutoReopenResolvedReason`), so it is covered by the open feed the moment it
   recurs, not by this widening. Approved as an explicit, fenced score-moving change (see
   Composition, "Score movement from the neighbor-set widening"); the golden calibration set is unaffected
   because the calibration harness (`cmd/vdr-calibrate`) feeds pre-computed asset facts
   directly into the round runner and never calls `proximate.ComputeAssetFacts` or either
   repository query.
2. **Asset-scoped only.** "Proximate" means same-asset. Cross-asset adjacency (same
   subnet, same trust zone) is not modeled; network reachability evidence feeds the
   Reachability/exposure treatment instead.
3. **CWE coverage is single-valued and pain-gated.** Only `primary_cwe` is consulted
   (a multi-CWE CVE contributes one), the stored value is the NVD Primary-designated
   weakness since the primary-CWE fix — falling back to the first listed CWE, disclosed in the
   sync logs, when no Primary entry carries a valid CWE — and the fence disables
   the pair signal for all adjusted_cvss tenants.
4. **Cluster signal requires product@version detail.** Sources without both a product
   name and a version cannot fire it: since the counting fix the family key case-folds both
   fields and rows lacking either are excluded from family formation, so name-only data
   can no longer form a cross-version family (this closes the earlier asymmetric-
   normalization gap — Code alignment, Divergence 3).
5. **Pair qualification consults severity and attack vector only.** The
   RCE+LPE pair members are qualified — both members clear a medium severity floor and
   the RCE member's CVSS vector must parse to AV:N, failing closed on unknown severity
   or absent/unparseable vectors. What is still not consulted: PR/UI/AC metrics,
   exploit-evidence flags on the pair members, and vulnerability age; a vector-less
   RCE member (e.g. a CWE sourced without any CVSS evidence) never qualifies even at
   high severity, by design. Interplay with limit 3: a multi-CWE CVE contributes one
   stored CWE, so its qualification rides on that single value.
6. **Fan-out amplification.** A proximate bonus is computed from asset-level facts
   and applies to EVERY open finding on the asset, so a signal's real portfolio
   effect is its offset times the asset's finding population, and the findings that
   constitute a pair each receive the bonus they jointly create. This is a design
   property of asset-level context signals, disclosed here; whether Round 5 needs a
   per-asset contribution budget is a registered whole-equation review question.
7. **Stale-asset signal preconditions (pre-enablement).** The disabled stale-asset
   signal, as written, fails open on missing assets (an absent LastSeen reads as
   never stale, inverting its own premise) and hardcodes a single 14-day window.
   Both must be fixed before any enablement decision; per the Derivation section,
   enablement also reopens the calibration record.
8. **All magnitudes are judgment**, graded Medium confidence by the platform itself.

## Classification justification

**Justified**, all layers. Each shipped constant (+0.25 / +0.5 / +0.25, thresholds 5 and
3, the disabled +0.25 placeholder, the declared 1.0 cap) is author judgment with a
stated rationale, alternatives, a falsifiable check (golden vectors G87-G90 exercise the
strongest signal through the real pipeline; the envelope guard freezes the table on
pain tenants), and a review cadence (pre-GA cutover; envelope-gated edits). The
calibration record certifies the word thresholds computed *with* these offsets present;
it does not fit any of them, and this dossier claims nothing stronger.
