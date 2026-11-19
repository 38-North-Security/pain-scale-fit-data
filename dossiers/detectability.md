# Factor dossier: Detectability

FedRAMP 20x evaluation factor (VER-EVA-EFA). Status: **considered — carried by adjacent factors;
no separate term shipped** (reclassified from "justified not-applicable" 2026-09-10, owner decision:
the factor is not absent from the equation; its scoreable content is carried where it lives, and a
separate term would double-count it). This dossier is the data-source survey behind that
classification. Read the survey before the conclusion: the conclusion is the survey's output, not
its premise.

## Definition

Detectability is how easy it is for a **threat actor** to become aware that the vulnerability exists.
It is an attacker-side property: given the vulnerability is present, how likely is an adversary to
find it — through internet scanning, banner fingerprinting, public disclosure, or reconnaissance.

**It is not defender-side scanner coverage.** This is the common misread. Whether VER's own scanners
can see a finding measures the provider's visibility, not the adversary's. A vulnerability our
scanners miss can be trivially discoverable by an attacker (an exposed version banner), and a
vulnerability we detect instantly can be nearly invisible to an outsider (an internal library CVE
behind three network layers). The two questions are independent. Defender-side coverage is already
handled elsewhere: drift-detection cadences (VDR-TFR-PDD) and the stale-asset proximate signal.

## Data source

None shipped. The data source question **is** this dossier: a survey of every candidate source that
could carry attacker-side discoverability, run against what the platform actually ingests and stores.
Eight categories were evaluated (see Derivation and Orthogonality). The survey found no available
field that encodes attacker-side discoverability without re-expressing a factor already scored.

## Formula

None. No round, signal, offset, floor, or CEL fact computes detectability. Stating this plainly:
there is nothing to document here, and the Code alignment section verifies the absence.

## Derivation (survey methodology)

For each candidate category the survey answered three questions:

1. **What does it measure?** The actual quantity, not the marketing name.
2. **Is it attacker-side discoverability?** Does it describe the adversary's chance of finding the
   vulnerability, per the Definition above?
3. **Is it orthogonal?** Or does it re-express a factor the pipeline already scores — the Round 3
   exploitability signals, the Round 2 exposure tiers and the IRV/NIRV deadline lane, or the
   known-threats evidence (KEV floor, ransomware-campaign signal)?

A category qualifies as a detectability source only if it passes all three. Categories were drawn
from what the codebase already consumes (1–4), plus external sources a future build could ingest
(5–8). Codebase claims were verified by source read on 2026-09-09 (see Code alignment).

### Survey results

**1. Internal CVSS vector components (AV, AC, PR, UI).**
Measures: preconditions and difficulty of *exploiting* the vulnerability once known. Attacker-side:
yes, but the wrong question — these describe the attack, not the discovery. AV=Network correlates
loosely with discoverability (network-facing code is probe-able), but that correlation is exactly
what the exposure tier already carries at the asset level. Orthogonal: no. All four components
already feed Round 3: the seeded `PR=None`/`PR=High`/`PR=Low`/`UI=None`/`PR+UI` signals, and the
disabled `vulnerable_role`/`interaction_initiator` facts derived from PR, AV, and UI. A
detectability signal built on AV/AC/PR/UI would score the same dimension twice, violating the
"one signal, one job" routing invariant.

**2. EPSS score and percentile.**
Measures: the probability of exploitation in the wild within 30 days (FIRST.org model). The platform
stores `epss_score`/`epss_percentile` per CVE (`vdr.epss_scores`, `epss_sync` job) plus the derived
LEV probability. Attacker-side: partially — discoverability is one latent input to the EPSS model
(publicity, exploit-code availability feed its features), but the published score is a composite that
cannot be decomposed to isolate it. Orthogonal: no. EPSS is already consumed twice: the "EPSS top 5%"
Round 3 signal and `InferExploitability`. Reusing it for detectability re-expresses exploitability
with a different label.

**3. KEV membership and ransomware-campaign intelligence.**
Measures: observed, confirmed exploitation. Attacker-side: it is *evidence that discovery already
happened*, not a measure of how easy discovery is — a selection on the outcome, not the propensity.
Orthogonal: no. This is the known-threats factor verbatim: the KEV N4 floor and the
`ransomware_campaign` signal in the seeded profile.

**4. Internet reachability / exposure tier (Round 2 + the deadline lane).**
Measures: which network positions can reach the asset. The four seeded tiers
(Public-Unauthenticated through Restricted-Segmented) offset the score in Round 2, and
each tier's `implies_internet_reachable` column routes findings into the IRV/NIRV
remediation-deadline lanes.
Attacker-side: it is a *precondition* to discovery — an unreachable vulnerability is undiscoverable
from outside — but reachability of the asset says nothing about awareness of the specific
vulnerability on it. Orthogonal: no. It is the reachability factor, already scored and already
driving deadlines. A detectability signal keyed on exposure tier would be Round 2 again.

**5. External attack-surface observation (Shodan/Censys-class internet scanning).**
Measures: what an internet-wide scanner actually observes about the estate — open ports, banners,
version fingerprints, indexed services. Attacker-side: **yes.** This is the one surveyed category
that genuinely measures adversary-eye-view discoverability: if a commodity scanner indexes the
vulnerable service banner, attacker awareness is cheap. Orthogonal: substantially — it observes
discovery exposure directly rather than inferring it from CVSS or exploitation evidence. Available:
**no.** The platform ingests nothing of this class (verified: no EASM integration, parser, or model
field exists). Two honest caveats even if ingested: such data observes *services*, and mapping an
observation to a *specific finding* often re-derives the finding itself (version-banner inference);
and coverage is partial (it sees nothing behind authentication). This category is the primary
reopen trigger, not a current source.

**6. Scanner/telemetry visibility (what VER's own scanners see).**
Measures: provider-side detection coverage. Attacker-side: **no, by definition** — see the
Definition section. Excluded on question 2 regardless of availability. Its legitimate uses are
already placed: drift cadence compliance and the (disabled) stale-asset proximate signal.

**7. Public-exploit / PoC availability feeds.**
Measures: whether working exploit code is published. Attacker-side: partially — publication implies
broad awareness, so it is a discoverability *event* proxy. Orthogonal: mostly no. Exploit-code
availability is an input feature of the EPSS model (category 2) and heavily overlaps known threats
(category 3): a vulnerability with a public PoC and observed use converges on KEV. The residual
orthogonal sliver — published PoC, no observed exploitation, low EPSS — is real but narrow, and no
validated feed distinct from EPSS's inputs is ingested today. Reopen trigger, not a source.

**8. Deception/canary and honeypot-derived signals.**
Measures: attacker activity observed against decoy assets. Attacker-side: yes, but it evidences
*attempts in the wild* — which is known-threats territory (category 3 at lower confidence) — not
the discoverability of a specific vulnerability on a specific real asset; per-finding attribution
is weak. Available: no. Nothing deception-derived is ingested (verified; the only "canary" in the
repo is a deployment-rollout staging note, unrelated).

## Orthogonality

The per-category analysis above is the heart of the dossier. Summary: of the eight categories,
four are already consumed by other factors (1–4), and reusing any of them as "detectability" would
double-count exploitability, reachability, or known threats. Two are attacker-side but not ingested
(5, 8). One is a narrow partial proxy that mostly collapses into EPSS and KEV (7). One fails the
definition outright (6). No available source is both attacker-side and orthogonal.

**Where the factor's content lives.** The survey's rejection logic, read forward, is a coverage
map: each scoreable slice of FedRAMP's definition ("how easy is it for a threat actor to become
aware of the vulnerability and how likely is that?") is carried by a factor already scored:

| Slice of attacker awareness | Carried by |
|---|---|
| Discovery by internet probing / scanning of the deployment | Exposure tier (Round 2 offset) + the IRV deadline lane |
| Awareness through public disclosure, exploit publication, chatter | EPSS (its published feature set includes exploit-code publication and public-awareness signals) → the EPSS top-5% signal |
| Maximum awareness: actively exploited in the wild, publicly cataloged | KEV floor + the ransomware-campaign signal (known threats) |
| Targeted reconnaissance of this tenant's specific deployment | **Not carried** — the honest residual; requires EASM-class observation data (reopen trigger 1) |

The equation therefore does not ignore detectability; it declines to score the same awareness
evidence twice. The one genuinely uncarried slice is named, with the ingestion capability that
would change the answer.

## Composition

Nothing composes today: no round consumes a detectability input, and the calibrated PAIN thresholds
were fit with no detectability term. A future build would gate on, in order:

1. An orthogonal source actually ingested (category 5 is the credible candidate).
2. A per-finding mapping with disclosed confidence (observation → asset → finding).
3. Signal routing that retires or fences the overlapping slice of existing signals, per the
   "one signal, one job" invariant.
4. Recalibration: a new term entering the adjusted-CVSS path invalidates the locked word-threshold
   calibration and must go through the golden-vector process before it moves live scores.

This dossier deliberately stops short of designing that build.

## Code alignment (verified 2026-09-09)

Searched the repo for any shipped detectability mechanism:

- Case-insensitive grep for `detectab` across the tree: hits only in requirement/coverage docs and
  one unrelated ingestion comment ("no detectable dimension", near-match matching). Zero hits in
  `internal/scoring/`.
- `internal/service/risk_profile_defaults.go` (the canonical seed): 5 rounds, 7 classifications,
  4 exposure tiers, 12 exploitability signals, 4 proximate signals, 5 N-rating thresholds — no
  detectability round, signal, or offset.
- `internal/scoring/cel/env.go`: the CEL environment exposes `cvss`, `vuln`, `asset`, `ingest`
  fact maps only. `internal/scoring/calculator/facts.go` (`BuildVulnFacts`) populates `kev`,
  `exploitable`, `ransomware_campaign`, `epss_percentile`, CVSS components, and the disabled
  role/initiator facts — no discoverability fact.
- Case-insensitive grep for `shodan|censys|honeypot|canary|attack.surface`: no ingestion code;
  doc-only mentions, none an EASM or deception source.

Conclusion: no detectability code exists. The N/A is honest against the source, not just the docs.

## External positioning

- **CVSS** (v3.1/v4.0): AV and AC are exploit-precondition metrics. Neither scores how likely an
  attacker is to *find* the vulnerability; CVSS has no discoverability metric at all.
- **SSVC** (CISA/CMU): treats the neighborhood through decision points — System Exposure
  (open/controlled/small) parallels our exposure tiers; the Exploitation decision point
  (none/PoC/active) handles attacker awareness only through observed evidence, exactly as our
  known-threats factor does. SSVC also declines to score discoverability as a propensity.
- **EPSS**: folds publicity and exploit availability into a single exploitation probability;
  discoverability is latent and non-separable in the published score.
- **FedRAMP**: VER-EVA-EFA (SHOULD) lists "detectability" among eight factors to *consider*,
  defined as: "How easy is it for a threat actor to become aware of the vulnerability and how
  likely is that?" (fedramp.gov, 2026 Consolidated Rules, primary-source verified 2026-09-10).
  The definition confirms the attacker-side reading this dossier adopts; FedRAMP publishes no
  scale or measurement spec for the factor. The mainstream frameworks' shared choice — score
  observed exploitation evidence, not discovery propensity — supports not inventing an unsourced
  propensity term. (An earlier revision of this section claimed FedRAMP "publishes no
  definition"; corrected 2026-09-10.)

## Alternates considered

The whole dossier is an alternates survey: the Derivation section evaluates **eight
candidate data sources** for an attacker-side discoverability term and finds none both
attacker-side and orthogonal to a factor already scored. The condensed roll-up:

- **A dedicated detectability term built from existing signals** (CVSS AV/AC/PR/UI, EPSS,
  KEV/ransomware, or exposure tier): rejected — each re-expresses exploitability,
  reachability, or known-threats and would double-count a calibrated dimension, violating
  the "one signal, one job" invariant.
- **External attack-surface observation (Shodan/Censys-class EASM)**: the one genuinely
  attacker-side, substantially orthogonal source — but **not ingested** (no EASM
  integration exists), so it is a reopen trigger, not a current source.
- **Public-exploit/PoC feeds** and **deception/canary telemetry**: partial proxies that
  mostly collapse into EPSS and known-threats, or are not ingested; both reopen triggers.
- **SSVC System Exposure / Exploitation and EPSS-only ranking**: considered (External
  positioning) — the mainstream frameworks likewise decline to score discovery *propensity*
  and instead score observed exposure/exploitation, which supports not inventing an
  unsourced term.
- **A learned/ML discoverability model** was **not formally evaluated**: with no
  attacker-side, orthogonal source ingested, there is nothing to train on. The
  discriminating experiment is the Phase B blind-panel detectability exemplar pair
  (G133/G134): it showed no consensus severity separation attributable to a discoverability
  attribute, so reopen trigger 4 did not fire and the carried classification stands on
  panel evidence, not judgment alone.

## Disclosed limits

1. The attacker-side reading of "detectability" is FedRAMP's own: the rule defines the factor
   as the threat actor's ease and likelihood of becoming aware of the vulnerability
   (primary-source verified 2026-09-10). FedRAMP publishes no scale or measurement spec, so the
   *measurement* remains ours to justify; the *reading* is official, not an interpretation risk.
2. The overlap analysis is qualitative. No fitted correlation study backs the "re-expresses an
   existing factor" judgments; they rest on what each source definitionally measures.
3. The survey is dated. It covers sources available or known as of 2026-09-09; the EASM and
   exploit-intelligence markets move, and the survey does not self-update.
4. Because nothing shipped, no calibration evidence exists in either direction. A future
   detectability term enters uncalibrated and must earn its offsets through the golden-vector
   process before affecting live scores.

## Classification justification

**Considered — carried by adjacent factors.** VER-EVA-EFA is a SHOULD to *consider* at least
eight factors. Detectability was considered — this survey is the consideration — and the result is
that every scoreable slice of attacker-side awareness is already carried by a scored factor (the
coverage map under Orthogonality), while no ingested field carries the residual slice (targeted
reconnaissance of a specific deployment). Shipping a separate detectability signal from the
available proxies would double-count calibrated dimensions and present a fabricated factor to
assessors; the honest treatment is the documented carry, with the uncarried residual named and its
reopen trigger stated. This dossier is the justification for that
outcome.

**Evidence trigger (owner decision 2026-09-10):** a detectability exemplar pair joins the Phase B
golden-vector authoring set — two findings identical except a discoverability attribute (exposed
version banner vs hidden). If the blind panel separates them beyond what the exposure tier
explains, that is the evidence a real term is needed and reopen trigger 4 fires; if not, the
carried classification stands on panel evidence, not judgment alone.

**Reopen triggers** — re-run this survey and revisit the classification if any of these occurs:

1. The platform ingests external attack-surface observation data (a Shodan/Censys-class EASM feed)
   mapped to tenant assets — category 5 becoming available removes the survey's central premise.
2. A validated public-exploit/PoC or disclosure-publicity feed is adopted that is demonstrably
   distinct from EPSS's input features, with per-CVE coverage — the category 7 sliver becoming
   sourceable.
3. FedRAMP publishes a **measurement expectation** for the detectability factor. (The
   definition half of this trigger is resolved: FedRAMP's one-line definition exists and is
   quoted above, 2026-09-10; it confirms the attacker-side reading and does not supply a
   measurement, so the classification stands.)
4. Golden-vector calibration evidence shows assessor severity-word labels varying with a
   discoverability attribute the existing six factors cannot express.

**Review cadence:** the reopen triggers are reviewed quarterly alongside the prevalence bucket
distribution review (same cadence, same owner: the accountable scoring owner), and unconditionally
at any calibration round that considers promoting a new factor.
