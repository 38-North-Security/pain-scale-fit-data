# Factor Dossiers

One dossier per factor of the FedRAMP 20x VER-EVA-EFA risk model. Each dossier is the complete, standalone justification for how VER treats that factor: its definition, data source, formula, the derivation of every constant, the proof it does not double-count another factor, and its exact alignment with the shipped code.

The audience is an outside reviewer. The VER equation will be published; every claim here must hold up for a reader with no access to internal trackers, and every constant must trace to either a reproducible empirical fit or an explicitly disclosed judgment with its derivation. A judgment presented as a calibration is the one failure this program exists to prevent.

## Factor-to-dossier map

| VER-EVA-EFA factor | Dossier | Status |
|---|---|---|
| Criticality | `criticality.md` | authored (pending close-out review) |
| Reachability | `reachability.md` | authored (pending close-out review) |
| Exploitability | `exploitability.md` | authored (pending close-out review) |
| Detectability | `detectability.md` | authored (considered — carried by adjacent factors; pending close-out review) |
| Prevalence | `prevalence.md` | planned |
| Privilege | `privilege.md` | authored (pending close-out review) |
| Proximate vulnerabilities | `proximate.md` | authored (pending close-out review) |
| Known threats | `known-threats.md` | authored (pending close-out review) |

The table above gives each factor's dossier and its status.

## Classification taxonomy

Every dossier declares exactly one classification for its factor's treatment, with the justification in the dossier body.

**Calibrated.** The treatment's constants were fit empirically against ground truth, and the fit is reproducible. The bar:

- A documented ground-truth set (e.g., the golden findings in `internal/scoring/pain/calibration/`) with a labeling methodology, inter-rater statistics, and disclosed adjudication.
- A reproducible fitting procedure (e.g., `cmd/vdr-calibrate`) a reviewer can re-run.
- Locked, versioned outputs enforced in CI, with reopen conditions stated.
- Honest limits: what the ground truth does and does not validate. A fit against synthetic or AI-assisted labels must say so and state what downgrades the class if independent human validation breaks the fit.

**Justified.** The treatment follows a principled formula whose constants are policy or judgment values, each with a documented derivation, a stated rationale, and disclosed limits. No empirical fit is claimed. This is the honest class for values with no industry-validated ground truth.

**Considered — carried by adjacent factors** (formerly "Justified N/A", renamed 2026-09-10). The factor deliberately has no separate computed term because its scoreable content is already carried by other scored factors. The dossier documents the survey behind that decision, maps each slice of the factor's definition to the factor that carries it, names any uncarried residual, and states the concrete triggers that would reopen the decision. A dossier in this class must show the factor was considered and where its content lives — never a bare "not applicable".

Nothing in this directory may claim "calibrated" for a constant that was chosen by judgment. If a factor mixes both (a calibrated core with judgment-valued inputs), the dossier classifies each layer separately.

## Offset-magnitude grounding decision

**Decision:** the offset-table magnitudes stay **justified** (author judgment) as their terminal classification. No fitting campaign is owed for them, and no dossier may describe one as pending. In scope: the classification ladder (+2.5 .. -2.0, `criticality.md`), the exposure-tier offsets (+0.75 .. -1.5, `reachability.md`), the Round-3 exploitability, privilege, and known-threats signal offsets (`exploitability.md`, `privilege.md`, `known-threats.md`), and the proximate signal offsets (`proximate.md`). The base-independent impact terms (`ExposureImpact`, `MisconfigImpact`, the cross-tenant term) and the public-data-exposure signal are not offset tables: each keeps its own record in `internal/scoring/pain/calibration/CALIBRATION.md`, which states what its labeled set does and does not ground.

**What the provenance record is.** The 2026-08-20 risk-equation review mandated a provenance memo for every offset magnitude. That memo is the per-value rationale in each dossier's Derivation section (for criticality, the owner-supplied table recorded 2026-09-09). It grounds each value's sign and its place in the ordering, and states plainly where a numeric magnitude has no derivation beyond that. It is the ceiling of what these values can honestly claim; it is not a placeholder for a later document.

**Why not fit them.** Making a magnitude fittable means a factorially designed labeled set that varies one classification, tier, or signal at a time while holding the rest fixed, so each offset's contribution is isolated. Seven classes, four tiers, and the signal offsets are on the order of twenty free magnitudes; isolating each against a few fixed backgrounds, at several base severities, with enough vectors per cell to separate a magnitude from panel noise, is several times the current 94-vector golden set, and fitting that many free parameters to one small panel invites overfitting. The labels would also come from the same panel process that independent human validation has not yet checked, so a fit would turn an unvalidated label set into a "calibrated" claim this directory forbids. The campaign evidence points the same way: when the locked fit broke (the U7 refit in `internal/scoring/pain/calibration/CALIBRATION.md`), the cause was a structural gap the offset stack could not express, and the remedy was a new base-independent term, not a magnitude change.

**What still checks them.** The golden set exercises the offsets in combination, so a badly wrong magnitude degrades the locked fit; that is an indirect check, not a per-value validation. Any edit to an offset table reopens the word-threshold calibration and trips the calibration-envelope checksum on pain-mode tenants.

**Disclosed, not owed.** Three review points stay in the open record for an outside reviewer to weigh; none is a pending deliverable:

- The criticality ladder ranks Boundary Asset (+2.5) above ID, Secrets & Control (+2.0): a deliberate call between two strong rationales, not a derivation.
- The Non-Fed Processing discount (-1.0) assumes pivot risk is priced by reachability and proximate context; if those under-price it for a tenant's topology, the discount does double duty.
- The CR/IR/AR triples per class have no per-value rationale table equivalent to the offset ladder's.

**Reopen triggers.** Any one of these reopens the decision and puts the affected magnitude on a fitting path:

1. The agreement analysis finds disagreement with the locked labels concentrated along one classification, tier, or signal dimension.
2. A panel round includes an exemplar that isolates a single offset, and the panel separates it beyond what the current magnitude explains.
3. Production ratings show systematic mis-ranking traceable to one class or tier.

## Required checks (every dossier)

- **Orthogonality.** Demonstrate the factor does not re-express any existing round, offset, or signal. A discovered overlap is recorded as a finding, ticketed, and stated in the dossier's disclosed limits; the factor's classification and any promotion path inherit it as a precondition.
- **Code alignment.** The dossier's stated formula and constants must match the implementing code at the cited paths. A dossier that finds a shipped constant indefensible files a ticket; it never edits the constant.
- **External positioning.** Name the established external treatment of the factor (CVSS specification metrics, SSVC decision points, EPSS methodology, CISA KEV practice, as applicable) and state where VER matches or deliberately diverges, with the rationale for divergence.

## Publication-preconditions ledger

Open findings from dossier work that must be resolved, or explicitly risk-accepted by the accountable scoring owner, before the equation publishes.

| # | Finding | Decision | State |
|---|---|---|---|
| 1 | Offset-table magnitudes are author judgment, not fit; no labeled set isolates any single offset (see "Offset-magnitude grounding decision" above) | Offset-magnitude grounding decision | Risk-accepted by the accountable scoring owner: magnitudes stay **justified**; reopen triggers stated |

## Writing a dossier

Copy `TEMPLATE.md`, fill every section, and delete none. A section that genuinely does not apply states why in one line. Constants appear with their exact shipped values and code paths; external claims carry citations a reviewer can follow.
