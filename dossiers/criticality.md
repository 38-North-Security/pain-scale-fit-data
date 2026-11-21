# Criticality

This is the factor dossier for criticality, the first of the eight factors that FedRAMP 20x rule VER-EVA-EFA
names (the rule's earlier identifier was FRR-VDR-10). Section 6.1 of the white paper The PAIN Scale
summarizes it. Each constant carries a class from section 1.1 of the white paper. This file calls the
first class "fitted": the value was fit to a labeled set by a procedure a reader can re-run. The fit record
(FIT_RECORD.md) holds that procedure.

## Definition

FedRAMP asks how critical the affected part of the cloud service offering is. VER reads criticality as the
value of the asset the finding sits on, not as a property of the vulnerability. Assets fall into seven
classes. Each class carries two things, and they do separate jobs:

1. A classification offset. It moves the adjusted scalar at step 2 of the impact calculation.
2. Confidentiality, integrity and availability requirements (CR/IR/AR), from FIPS 199 reasoning. They feed
   only the breadth ceiling at step 11, and never act as a second discount below the severity word.

An earlier design let CR/IR/AR cap the rating outright, a second discount on top of the offset the panel had
already seen. Golden vector G49, an unauthenticated KEV remote code execution on an ancillary segmented
asset, has the panel consensus disruptive; the old cap held it at N2, and the current rule replaced the cap.

## Data source

- Classification assignments on assets and asset groups. The winning offset is the largest across the
  assignments, and a direct asset assignment overrides group assignments.
- The default class table below, which a tenant can edit. Under the fitted configuration (the tables,
  signals and terms the fit ran with), an edit trips the integrity guard and recalculation fails closed.
- CR/IR/AR, resolved for each axis by one five-step rule. The first step that gives a value wins: the
  asset's own override; the strictest override across its groups; the highest value among its
  classifications (its direct assignments if it has any, else the union of its groups' assignments); the
  system's FIPS 199 categorization in the active risk profile; a moderate default. The score, the display
  and ingest all use this one rule.
- Scores recompute when a countermeasure, vulnerability, asset or asset group changes, and once a night.

## Formula

| Class | Offset | CR / IR / AR |
|---|---|---|
| Boundary Asset | +2.5 | High / High / Moderate |
| ID, Secrets & Control | +2.0 | High / High / High |
| Multi-Tenant Federal Data Store | +2.0 | High / High / High |
| Single-Tenant Federal Data Store | +1.0 | High / High / Moderate |
| Fed Processing | 0.0 | Moderate / High / Moderate |
| Non-Fed Processing | -1.0 | Low / Moderate / Moderate |
| Ancillary | -2.0 | Low / Low / Low |

The ladder centers on Fed Processing at 0.0, where a finding rates by its own CVSS score alone. The top is
+2.5 and the bottom is -2.0, so asset value can raise a rating further than it can lower one. On the current
path a positive offset is multiplied by the finding's own severity divided by 10, clamped to 0 to 1, and a
negative offset applies in full. On the legacy path every offset applies in full.

CR/IR/AR collapse to a grade: High on two or more axes is 5, exactly one High is 4, a Moderate high-water
mark is 3, all Low is 2. Grade 5 permits N5, 4 permits N4, 3 permits N3 and 2 permits N2. The rating is the
larger of the one-agency rating and the smaller of the breadth-lifted rating and the ceiling (section 4 of
the white paper). The KEV floor applies after the ceiling and overrides it (see the known-threats dossier).

## Provenance of every constant

- The three word thresholds: fitted. They are 0.1095, 0.3083 and 0.4924 on the normalized scalar, with a
  normalizing maximum of 21.0. The fit record holds the labels, the fit and its statistics.
- The scaling rule: fitted. A sweep compared seven candidate rules. The positive-only family won with
  ordinal loss 10 against 11 and zero under-calls, and linear was chosen as the simplest tied curve.
- The seven offset sizes: asserted. Each has a recorded rationale for its sign and its place in the order,
  and none has a derivation for its size: 2.5 against 3.0 for Boundary Asset has no basis. The golden set
  checks the sizes only in combination. The fit record states the decision not to fit them.

| Class | Rationale |
|---|---|
| Boundary Asset | Blast radius plus simultaneity: a compromised trust-zone chokepoint reaches everything behind it at once. |
| ID, Secrets & Control | Direct access: compromise yields credentials or control outright, with no further pivot. |
| Multi-Tenant Federal Data Store | Cross-tenant scale: one compromise exposes many tenants' federal data. |
| Single-Tenant Federal Data Store | Real federal data with a bounded blast radius: one tenant's worth. |
| Fed Processing | Context-dependent: impact rides on the finding itself. The neutral middle. |
| Non-Fed Processing | Pivot-only value: no federal data on the asset. Its worth to an attacker is as a stepping stone. |
| Ancillary | No meaningful pathway to federal data or control. |

- Two orderings are open to expert review: the ladder ranks a chokepoint's reach (+2.5) above direct
  credential access (+2.0); and the -1.0 for Non-Fed Processing assumes that reachability and proximate
  vulnerabilities already score an asset's value as a stepping stone. If they do not, the -1.0 removes
  value that no other factor adds back.
- The CR/IR/AR triples: asserted, from FIPS 199 reasoning. Boundary Asset, for example, carries High
  confidentiality and integrity although it holds no federal data, on the pivot rationale. No per-value
  rationale table exists for the triples.
- The grade collapse and the ceiling mapping: asserted. Their falsifiable anchor is the guarantee they keep:
  an all-Low asset can never reach N5 by agency breadth alone. The panel never saw the ceiling.
- No floor under the low-asset discount. A floor was proposed, because a remote code execution on a
  low-value asset is still serious. G132, a severe finding on a low-value segmented asset, came back
  unanimous narrow, the word the discounted score gives. That is consistency with the fit, from the same
  panel, not an independent check. An example that contradicts G132 reopens the question.

## Overlap with every other signal

- CR/IR/AR against the offset: only the offset carries asset value at the word level.
- Reachability: the tier measures network position, not asset value. A public boundary appliance takes
  both the Boundary Asset offset and the Public-Unauthenticated tier offset.
- Exploitability, privilege, known threats and proximate vulnerabilities: their offsets are evidence about
  the finding or its neighbors and are never scaled by severity, so asset value cannot amplify them. The
  KEV floor overrides the ceiling: active exploitation outweighs asset value.
- Agency breadth enters only through the word-to-N mapping, and the ceiling limits exactly that lift.
- The public-data-exposure and cross-tenant terms read the winning classification's High confidentiality
  requirement as a gate, not as a second offset.
- Countermeasure credit scales the whole adjusted scalar after the offsets and does not read the class.
- Detectability and prevalence do not change the score.

## Position against the public frameworks

- CVSS Environmental metrics use CR/IR/AR as multipliers on the impact sub-scores. VER uses them as a breadth
  ceiling, and carries asset value as an additive offset that can be audited step by step in the trace.
- SSVC: Mission Impact and Human Impact are the closest analogue. VER matches their intent on a continuous
  scale rather than as a branch in a decision tree.
- EPSS takes no asset-value input, and VER keeps asset value out of its exploitability signals too.
- CISA KEV due dates ignore asset criticality. The remediation matrix has no asset-value axis either.
- FIPS 199 and NIST SP 800-60 are the source of the CR/IR/AR vocabulary and the high-water-mark idea.

## Disclosed limits

1. The offset sizes, the CR/IR/AR triples, the grade collapse and the ceiling mapping are asserted. Only
   the thresholds and the scaling rule are fitted.
2. Classification assignments, requirement overrides and agency counts are ordinary tenant data that move
   ratings and deadlines. The integrity guard hashes the tables, not the assignments. A later downgrade is a
   matter for integrity monitoring, not for the score.
3. A direct asset tag overrides a more-critical group tag, and nothing flags it.
4. The panel is four prompted AI-model personas, not four humans, and the accountable scoring owner ruled
   the 2-2 splits. The fit record states this in full.
5. On the legacy path the offsets apply in full, so the over-weighting the scaling rule fixes is present
   there. The legacy cap on unsupported N5 ratings bounds its worst case.
6. An asset that serves no agency gets a simulated rating, computed as for one agency and labeled
   simulated (section 3, step 10 of the white paper). A setting, off by default, decides whether an asset
   can record zero agencies.
