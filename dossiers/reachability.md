# Reachability

This is the factor dossier for reachability, the second of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.2 of the white paper The PAIN
Scale summarizes it. Each constant carries a class from section 1.1 of the white paper. This file calls the
first class "fitted": the value was fit to a labeled set by a procedure a reader can re-run. The fit record
(FIT_RECORD.md) holds that procedure.

## Definition

Two FedRAMP rules apply. VER-EVA-EFA (a SHOULD) asks the provider to consider reachability in context.
VER-EVA-EIR (a MUST) asks the provider to determine for each finding whether it is internet-reachable. VER
represents reachability twice, at two granularities:

1. Four exposure tiers on the asset. A tier adds a bounded offset at step 3 of the impact calculation.
2. An internet-reachable determination on each finding. It selects the column of the FedRAMP remediation
   matrix, so its main effect is on the deadline, not on the severity word.

Reachability acts mainly on the deadline, on purpose. The matrix keys the deadline on the rating and the
exploit category, and internet reachability is part of the exploit category. A large effect on the word as
well would count the same fact on both axes of the matrix.

## Data source

- Exposure tiers, assigned to assets and asset groups. A direct asset assignment overrides group
  assignments.
- The internet-reachable determination. It comes from the scanner when the source reports it, for example
  a finding that asserts an internet gateway in the scanned network path. Otherwise it is inferred from the
  tier: the two public tiers count as reachable and the two internal tiers as not. Each tier carries an
  explicit value for this inference, so renaming a tier does not change it. No tier gives no inference.
- Provenance. VER records whether each determination was observed by a scanner or inferred from the tier.
  An observed determination is reset when the evidence behind it goes away.
- The exposure seed also reads a scanner-reported open port and the finding's severity.

## Formula

| Tier | Offset |
|---|---|
| Public-Unauthenticated | +0.75 |
| Public-Authenticated | 0.0 |
| Internal-Routable | -0.75 |
| Restricted-Segmented | -1.5 |

On the current path a positive tier offset is multiplied by the finding's severity divided by 10, and a
discount applies in full. On the legacy path every offset applies in full.

The deadline column. A finding that is not likely exploitable takes the not-exploitable column whatever its
reachability. A likely-exploitable finding takes the internet-reachable column when it is reachable and the
not-reachable column otherwise. Section 5 of the white paper gives the matrix: rows N2 to N5 transcribed
from VDR-TFR-PVR, and 192 days for N1. A combination missing from the matrix falls back to the shortest
window in the matrix, computed from the cells, and raises an operator alert.

The exposure seed (step 1 of the impact calculation) gives a finding with no CVSS score a seed of 9.0 for
critical or high, 5.0 for medium, 2.0 for low and 0 for informational or unknown. The seed becomes the
finding's severity for the scaling rule. All of these must hold: the current path; no stored CVSS score or
vector; finding-level internet reachability; reachability observed by a scanner, not inferred from the tier;
and a reported open port.

## Provenance of every constant

- The tier offsets: asserted. The order follows standard network-security reasoning: unauthenticated
  public exposure inflates, authentication removes the inflation, internal-only discounts, and segmentation
  discounts most. The sizes are symmetric around zero with a double-weight bottom step, and nothing derives
  them beyond that. A yes-or-no internet-facing flag was rejected: it cannot tell an authenticated public
  application from an open port, or an internal service from a segmented one. The fit record states the
  decision not to fit the offset sizes and its reopen triggers.
- The exposure seed ladder: fitted. Twelve labeled exposure findings with no CVSS score (G91 to G102) carry
  it, with Fleiss kappa 0.944 and no 2-2 split. Before the seed existed these findings scored near zero, and
  the best thresholds fit 3 of 12, which under the fit rule (defined in the fit record) forced a change to
  the equation. At the first lock the seed classified all 12 exactly. At the current lock it classifies 11
  of 12 exactly: G96 is one over-call, disruptive rated debilitating, and none is an under-call. The three
  negative controls (an intended HTTPS listener, a redirect listener and an internal-only SSH port) stay
  minimal.
- The deadline columns: transcribed. FedRAMP set the matrix and VER copies it, so no class applies. The
  cells were checked against the rule text of VDR-TFR-PVR. They replaced an earlier matrix that varied by
  system impact and gave some systems longer windows than FedRAMP's.

## Overlap with every other signal

- Tier offset against deadline column: the one real overlap, and it is bounded. A Public-Unauthenticated
  asset takes +0.75 on the word and, without a scanner value, counts as reachable, which selects the
  shorter column. The offset says exposure makes the consequence somewhat worse. The column says exposure
  makes the fix more urgent.
- Criticality: the class measures asset value and the tier measures network position, at separate steps.
- Exposure seed against tier offset: the seed stands in for a missing CVSS score, and the tier offset then
  applies on top of it as on a real score. On a Public-Unauthenticated asset both encode internet exposure.
  Ten of the twelve exposure findings sit on Public-Unauthenticated assets, so the fit covered that shape.
- The misconfiguration seed cannot apply together with the exposure seed: the port gate sends findings with
  a port to the exposure seed, and the misconfiguration seed needs no port.
- Exploitability: reachability picks a column only inside the likely-exploitable branch. The two
  determinations are the two axes FedRAMP defines.
- Known threats, privilege and proximate vulnerabilities read no reachability.
- Detectability: discovery by internet probing is carried here (see the detectability dossier).
- Prevalence does not change the score.

## Position against the public frameworks

- CVSS: Attack Vector describes the flaw's own access precondition, not the asset's network position. VER
  keeps it inside the base score and adds the tier as context. VER does not use the Environmental Modified
  Attack Vector, because a tier assigned on the asset is stable and auditable.
- SSVC: System Exposure is the closest analogue to the tiers, and SSVC routes it to the decision, not to a
  severity re-score. VER matches that: reachability mainly drives the deadline.
- EPSS has no reachability input.
- CISA KEV due dates are flat per finding. VER follows FedRAMP's finer matrix, and for a KEV finding the
  earlier of the matrix date and the CISA date applies.
- FedRAMP VDR-TFR-PVR is the direct source of the deadline construction.

## Disclosed limits

1. The tier offset sizes are asserted. The fit checks them only in combination.
2. Reachability inferred from the tier still selects the deadline column. VER-EVA-EIR allows an evaluation
   rather than an observation, but a reader of a deadline should know it.
3. Unknown reachability resolves to not reachable, which gives the longer deadline. This is deliberate, and
   each such finding is flagged. A reader of a not-reachable deadline should check whether it rests on an
   evaluation or on the absence of one.
4. Whether reachability should move the severity word more strongly, the way SSVC weights exposure, is an
   open question. One side: the word should show exposure. The other: a large word effect counts
   reachability twice against the matrix. This dossier records the current placement and does not decide.
5. Public-Authenticated and an asset with no tier are equal on the word (both 0.0). At a base of 0 the
   public premium shrinks toward zero, because positive offsets scale with severity.
6. The exposure seed covers one shape: no CVSS, a reported port and observed reachability. A no-CVSS
   finding that fits neither the exposure gate nor the misconfiguration gate seeds zero. That is an
   accepted false negative, not the safe direction.
7. The exposure labels come from the same AI-persona panel as the rest of the fit, with the limits the fit
   record states.
