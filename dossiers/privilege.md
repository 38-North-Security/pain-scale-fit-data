# Factor dossier: Privilege (VER-EVA-EFA)

Classification: **justified** (all layers; no privilege constant is calibrated)

## Definition

FedRAMP wording (rule VER-EVA-EFA, formerly FRR-VDR-10, FedRAMP Consolidated Rules for
2026, "Vulnerability Evaluation and Reporting"):

> "Providers SHOULD consider at least the following factors when considering the context
> of the cloud service offering to evaluate detected vulnerabilities: […]
> Privilege: How much privileged authority or access is granted or can be gained from
> exploiting the vulnerability?"

VER's operational reading: VER treats Privilege as the authentication precondition an
attacker must satisfy before exploitation, read from the CVSS v3.x Privileges Required
(PR) metric. A vulnerability exploitable with no account is riskier than one requiring an
administrator account, because the attacker population is larger and the compromised
authority delta is greater. This is a deliberate proxy: CVSS PR measures privileges
*required*, not privileges *gained*. See Disclosed limits.

## Data source

- **Input:** the CVSS v3.x base vector string stored on the vulnerability record
  (`vdr.vulnerabilities.cvss_v3_vector`), loaded per finding by
  `RiskAnalysisRepository.GetVulnerabilityDataForTenant` (`internal/repository/risk_analysis.go`).
- **Parsing:** `calculator.BuildVulnFacts` (`internal/scoring/calculator/facts.go`) parses
  the vector via `cvss.ParseVector` and emits the `cvss.PR` and `cvss.UI` facts, plus the
  role/interaction derived facts `vuln.vulnerable_role` and `vuln.interaction_initiator`.
- **Missing data behavior:** an empty or unparseable vector omits the metric keys
  entirely. Accessing a missing key raises a CEL runtime error (there is no
  "missing key evaluates false" semantic), and `applyPredicateRound` swallows
  predicate-evaluation errors (`internal/scoring/calculator/rounds.go`; the
  observability fix covers the swallow), so no privilege signal fires
  and no offset applies. The net behavior — silent, never guessed — is as
  designed, but the mechanism is the error-swallow, not a CEL fallback: a
  fix that propagates errors instead of continuing would change this
  factor's behavior, and must preserve the fail-silent-but-observable
  direction per signal.
- **Freshness:** the vector is set at ingest from the scanner or CVE source and does not
  decay. No sync job refreshes it; a rescan that reports a new vector updates it through
  the normal ingest path.

## Formula

Round 3 (Exploitability) evaluates each enabled signal's CEL predicate against the fact
map and adds the signal's offset to the adjusted CVSS scalar
(`RoundRunner.applyPredicateRound` in `internal/scoring/calculator/rounds.go`).

Enabled privilege signals, seeded by `service.FedRAMP20xDefaults`
(`internal/service/risk_profile_defaults.go`):

| Signal | Predicate | Offset | Confidence |
|---|---|---|---|
| PR=None | `cvss.PR == "N"` | **+0.5** | High |
| PR=High | `cvss.PR == "H"` | **-0.5** | High |
| PR=Low | `cvss.PR == "L"` | **0.0** | High |
| PR+UI both required | `cvss.PR != "N" && cvss.UI != "N"` | **-0.5** | High |

Disabled (ship `Enabled=false`; placeholder offsets, staged replacement):

| Signal | Predicate | Placeholder offset | Confidence |
|---|---|---|---|
| Role=Unauthenticated | `vuln.vulnerable_role == "unauthenticated"` | +0.5 | Medium |
| Role=Privileged | `vuln.vulnerable_role == "privileged"` | -0.5 | Medium |
| Initiator=Listener | `vuln.interaction_initiator == "listener"` | +0.5 | Medium |
| Initiator=Client | `vuln.interaction_initiator == "client"` | -0.25 | Medium |

The derived facts (`BuildVulnFacts`, `internal/scoring/calculator/facts.go`):
`vulnerableRole` maps PR=N to "unauthenticated", PR=L to "user", PR=H to "privileged";
`interactionInitiator` maps UI=R to "client" (UI takes precedence), else AV=N/A to
"listener" and AV=L/P to "parser".

Related constants:

- `LowConfidenceDiscount = 0.5` (`internal/scoring/calculator/rounds.go`): halves a
  Low-confidence signal's offset when the profile's confidence discount is enabled. It is
  a **placeholder, never calibrated**, per its own code comment. It cannot touch the
  privilege signals today (all High or Medium), and the flag ships off.
- Round-3 offsets are **not** severity-scaled: `ScaleRoleOffset`
  (`internal/scoring/calculator/rounds.go`) scales only Round-1/Round-2 positive offsets
  under pain mode. Signal offsets apply flat by design, because exploitability evidence
  is about the finding, not the asset.

## Derivation

Every privilege magnitude is **author judgment**. None is calibrated.

- **+0.5 / -0.5 (PR=None / PR=High).** Rationale: half a CVSS severity band
  (bands are ~2.0 wide on the 0-10 scale under the default N thresholds; 0.5 moves a
  finding a quarter band). Symmetric so the unauthenticated inflation and the
  admin-required discount carry equal weight. Alternatives considered: reusing CVSS's own
  PR weighting delta (rejected: it is already inside the base score; see Orthogonality),
  or a larger +1.0 (rejected: would let privilege alone cross a whole N band without
  corroborating evidence).
- **0.0 (PR=Low).** The explicit neutral midpoint. Present as a signal so the treatment
  of every PR value is visible and tenant-configurable, not implicit.
- **-0.5 (PR+UI both required).** A combined-precondition discount: when both an account
  and a victim action are required, the practical attacker population shrinks more than
  either precondition alone suggests. Judgment magnitude, same half-band unit.
- **Role/interaction placeholder offsets (+0.5 / -0.5 / +0.5 / -0.25).** Copied from the raw
  signals they will replace (Initiator=Client is intentionally softer than the -0.5 raw
  UI discount, judgment). They ship disabled precisely because they are uncalibrated.
  The staged design: at the single pre-GA cutover, an operator enables the four
  role/interaction signals and disables the raw PR/UI signals **in the same step**, so
  the same dimension is never counted twice (the "one signal, one job" routing
  invariant, documented at the seed site in `internal/service/risk_profile_defaults.go`).
  The placeholder offsets must be calibrated against the golden vectors at that cutover;
  enabling them also raises the realizable maximum scalar and reopens the calibration
  record (`internal/scoring/pain/calibration/CALIBRATION.md`, reopen conditions).
- **Falsifiable check:** the golden-vector calibration ran all 90 labeled
  findings through the pipeline with these offsets active. It certifies the word
  thresholds *given* these tables; it explicitly does **not** validate the offset
  magnitudes themselves (CALIBRATION.md, "What this calibration does and does NOT
  certify"). A magnitude change trips the calibration envelope guard and
  fails recalc closed on pain-mode tenants.
- **Review cadence:** pre-GA cutover (mandatory, for the placeholders); any
  offset-table edit reopens the calibration record.

Never blended: no privilege constant is presented as calibrated anywhere in this dossier.

## Orthogonality

Signals and layers this factor could double-count, walked one by one:

- **CVSS base score.** PR already lowers the CVSS exploitability sub-score inside the
  base. Adding +0.5 on PR=N therefore re-emphasizes a metric the base already priced.
  This is a **named designed exception**: FedRAMP names Privilege as its own evaluation
  factor, and VER deliberately weights it above CVSS's internal treatment so the factor
  is visible, tunable, and auditable per tenant. The double-emphasis is disclosed, not
  hidden.
- **UI=None (+0.5) signal.** Owned by the Exploitability factor (see
  `exploitability.md`), not by Privilege. It is listed here only because the PR+UI
  combined discount reads UI.
- **Stacking inside this factor.** The predicates are independent, so a PR=H, UI=R
  finding collects PR=High (-0.5) *and* PR+UI (-0.5) = -1.0 total discount, and a PR=N,
  UI=N finding collects PR=None (+0.5) *and* UI=None (+0.5) = +1.0 total inflation. The
  stack is by design (the combined-precondition case is genuinely harder than either
  alone), and the extremes are what the calibration scalar range was built on
  (`pain.MaxImpactScalar` in `internal/scoring/pain/policy.go` budgets the full
  exploitability sum at 1.75).
- **Role/interaction signals.** These duplicate the raw PR/UI signals by
  construction (v1 derives them *from* PR/UI). The routing invariant prevents
  double-counting: they are never enabled together with the raw signals. Enforcement is
  operational (the cutover step), not mechanical; a misconfigured profile that enabled
  both would double-count, which the calibration envelope would surface as an
  uncalibrated regime but not block on adjusted_cvss tenants. Disclosed limit.
- **`InferExploitability`** (`internal/ingestion/inference.go`) also reads PR (PR=N +
  UI=N + AC=L infers exploitable). That inference feeds the `is_exploitable` flag and
  deadline categories, not any seeded scoring signal, so there is no score-side
  double-count. Division of labor documented in `exploitability.md`.
- **Asset classification (Round 1).** Asset role offsets are about the asset, privilege
  signals about the finding. No shared input.

## Composition

- **Round/lane:** Round 3 (Exploitability, `RiskRoundKindExploitability`), evaluated by
  `RoundRunner.Run` in ordinal order after asset classification (Round 1) and exposure
  tier (Round 2).
- **What it can move:** the adjusted CVSS scalar, by -1.0 to +0.5 net across the
  privilege signals (PR portion), and through it the N rating via the threshold table
  (`AdjustedToImpactRating`, `internal/scoring/calculator/nrating.go`) or the pain word
  cut.
- **What it cannot move:** the KEV floor (a privilege discount never lowers a KEV
  finding below N4; `ApplyKEVFloor` / `RatePain` apply after Round 3), the SLA deadline
  window directly (impact-agnostic by design), and the unevidenced-N5 cap
  (privilege inflation alone cannot manufacture N5 without KEV, observed reachability,
  or a raw-critical base).
- **Score-moving vs inert:** the four raw PR/UI signals are **live and score-moving**
  for every tenant. The four role/interaction signals are **inert** (`Enabled=false`) until the
  pre-GA cutover.

## Code alignment

Checked 2026-09-09 against the live tree (post-merge):

- `internal/service/risk_profile_defaults.go` — `FedRAMP20xDefaults`,
  `ExploitabilitySignals` block: all eight signals, offsets, predicates, enabled flags,
  confidence grades as tabulated above. Match.
- `internal/scoring/calculator/facts.go` — `BuildVulnFacts`, `vulnerableRole`,
  `interactionInitiator`: derivations as described. Match. Note: `vulnerableRole`'s
  default branch returns "unauthenticated" for an unrecognized PR value; unreachable
  after a successful vector parse (PR is a closed enum), and fail-toward-inflation if it
  ever fired.
- `internal/scoring/calculator/rounds.go` — `applyPredicateRound`, `ScaleRoleOffset`,
  `LowConfidenceDiscount`: flat application, no severity scaling on Round 3, discount
  constant is an uncalibrated placeholder per its own comment. Match.
- **Divergence (2026-09-10 walkthrough correction):** this dossier and the
  `facts.go` doc comment previously claimed "CEL returns false on a missing
  key". That semantic does not exist; the real mechanism is the
  `applyPredicateRound` error-swallow (see Missing data behavior above; comment
  fix rides the observability work).
- **Closed divergence — declared input validation is enforced
  (merged 2026-09-16).** The `validate:` tags on the exploitability-signal
  inputs (offset range -10..+10, name length, confidence enum) were never
  executed: the Create/Update handlers ran only the CEL predicate check, and
  the database column accepts roughly ten times the documented offset range.
  The Create and Update handlers now run the struct validation before the
  write, so an out-of-range value is refused at the handler on both scoring
  paths.

## External positioning

- **CVSS v3.1** (FIRST.org, Specification Document, metrics PR and UI:
  https://www.first.org/cvss/v3.1/specification-document): VER consumes CVSS PR/UI as
  its input and **diverges** by re-weighting them additively on top of the base score.
  Rationale: FedRAMP names Privilege as a standalone factor; burying it inside the base
  would make the factor unauditable and untunable.
- **SSVC** (CISA SSVC guide, https://www.cisa.gov/ssvc; CERT/CC SSVC,
  https://certcc.github.io/SSVC/): SSVC has **no direct privilege decision point**. Its
  Automatability and (in the CERT/CC tree) Utility / Value Density points partially
  overlap the same ground (how cheap and rewarding exploitation is), but nothing in SSVC
  asks "what authority is gained". VER's treatment is positioned honestly as beyond-SSVC
  structure driven by the FedRAMP factor list, not as an SSVC alignment.
- **EPSS** (FIRST.org, https://www.first.org/epss/model): probabilistic exploitation
  forecast; does not model privilege. No overlap claimed.
- **KEV** (CISA): no privilege dimension. No overlap claimed.

## Alternates considered

- **Leaving PR inside the CVSS base** (reusing CVSS's own PR weighting delta rather than
  adding a signal): evaluated (Derivation, External positioning) and rejected — burying
  the factor in the base would make FedRAMP's named Privilege factor unauditable and
  untunable per tenant. The additive re-weight is a disclosed, deliberate double-emphasis.
- **A larger +1.0 privilege offset**: rejected — it would let privilege alone cross a
  whole N band without corroborating evidence; the half-band +0.5/-0.5 unit keeps the
  factor bounded.
- **A real privileges-*gained* derivation** (the FedRAMP factor asks about authority
  granted or gained; VER proxies it with the inverse of PR-required): an **open design
  item**, referenced at the seed site (the RADAR/TRACE design note), not built this round.
  The `vulnerable_role` fact is v1-derived from PR — richer vocabulary, not yet
  richer evidence.
- **SSVC Automatability / Utility / Value Density**: considered (External positioning) —
  they partially overlap "how cheap and rewarding exploitation is" but no SSVC decision
  point asks "what authority is gained", so VER's treatment is positioned as beyond-SSVC.
- **EPSS-only ranking and a learned/ML privilege model** were **not formally evaluated**:
  neither EPSS nor KEV models privilege, and PR is read directly from the CVSS vector, so
  there was no external signal to substitute and no labeled privileges-gained set to train
  on. No structural alternate here is queued for the Phase B panel; the privileges-gained
  derivation is the open design work.

## Disclosed limits

1. **Required vs gained.** The FedRAMP factor asks how much authority is *granted or
   gained*. CVSS PR measures the privileges *required* to exploit. VER currently proxies
   "gained" with the inverse of "required", plus whatever CVSS Scope/C/I/A already carry
   in the base. A finding that requires low privilege but grants root is under-described
   by this factor today. The `vulnerable_role` fact is v1-derived from PR, so it
   is richer in vocabulary but not yet in evidence; a real privileges-gained derivation
   is an open design item (see the seed-site comment referencing the RADAR/TRACE design
   note).
2. **All magnitudes are judgment.** The calibration certifies the threshold cut given
   these tables, not the tables.
3. **The routing invariant is procedural.** Nothing mechanical prevents an operator from
   enabling the signals without disabling the raw ones on an adjusted_cvss
   tenant; on a pain tenant the envelope guard fails the recalc closed but does not
   explain the routing rule.
4. **Silent on vectorless findings.** A finding with no CVSS vector receives no
   privilege treatment at all, and no fallback estimate is attempted (fail-silent by
   design, disclosed here).

## Classification justification

**Justified**, all layers. Every shipped privilege constant (+0.5, -0.5, 0.0, -0.5, and
the four role/interaction placeholders) is an author-judgment value with a stated rationale, a
falsifiable check (the golden-vector harness plus the envelope guard), and a review
cadence (pre-GA cutover). The only calibrated artifacts these signals touch are the word
thresholds and the scaling rule, which are calibrated *around* these tables, not over
them — `internal/scoring/pain/calibration/CALIBRATION.md` states this explicitly, and
this dossier claims nothing stronger.
