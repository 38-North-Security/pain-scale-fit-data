# Reachability

This is the factor dossier for reachability, the second of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.2 of the white paper The PAIN
Scale summarizes it. Each constant carries a class from Section 1.1 of the white paper. This file calls the
first class "fitted": the value was fitted to a labeled set by a procedure that a reader can rerun. The fit
record (FIT_RECORD.md) holds that procedure.

## Definition

Two FedRAMP rules apply. VER-EVA-EFA (a SHOULD) asks the provider to consider reachability in context.
VER-EVA-EIR (a MUST) asks the provider to determine for each finding whether it is internet-reachable. The
model represents reachability in both calculations:

1. Four exposure tiers on the asset. A tier adds a bounded offset at step 3 of the rating calculation.
2. An internet-reachable determination on each finding. It selects the column of the FedRAMP Remediation
   Timeframe Matrix, so its main effect is on the deadline, not on the severity level.

Reachability has a large effect on the deadline and a small effect on the rating. The matrix indexes the
deadline by the rating and by exploitability and reachability. A reachability fact that set both the rating
and the column at full weight would be counted twice, once on each axis of the matrix.

## Data source

- Exposure tiers, assigned to assets and asset groups. A tier assigned to the asset directly takes
  precedence over one assigned through a group.
- The internet-reachable determination. When a scanner whose output the product parses directly reports
  internet reachability, for example a finding that asserts an internet gateway in the scanned path, the
  reported value is used and is recorded as observed. Otherwise the value is inferred from the tier and is
  recorded as inferred: the two public tiers imply reachable and the two internal tiers imply not
  reachable. Otherwise reachability is unknown, and the finding is determined not reachable and is flagged.
- An observed determination is reset when the scanner evidence for it is removed.
- The exposure substitute base score also reads a reported open port and the reported severity.

## Formula

| Exposure tier | Offset | Implied reachability |
|---|---|---|
| Public-Unauthenticated | +0.75 | Reachable |
| Public-Authenticated | 0.0 | Reachable |
| Internal-Routable | -0.75 | Not reachable |
| Restricted-Segmented | -1.5 | Not reachable |

A positive tier offset is multiplied by the base score divided by 10, and a negative one is added in full.

The deadline column. A finding that is not likely exploitable takes the not-likely-exploitable column
whatever its reachability. A likely-exploitable finding takes the internet-reachable column when it is
reachable and the not-reachable column otherwise. Section 5 of the white paper gives the matrix: rows N2 to
N5 are transcribed from VDR-TFR-PVR, and the model applies 192 days for N1. When a combination of inputs
has no cell, the model assigns the shortest timeframe in the matrix, computed from the cells.

The exposure substitute base score (step 1 of the rating calculation) gives a finding with no CVSS score a
base score of 9.0 for a reported severity of critical or high, 5.0 for medium, 2.0 for low and 0 for
informational or unknown. The scaling rule then uses that value as the base score. It applies when all of
the following hold: the finding has no stored CVSS score; it has no stored CVSS vector; it is recorded as
internet-reachable; a scanner observed the reachability, and it is not inferred from the tier; and the
finding reports an open port.

## Class of every constant

- The tier offsets: asserted. Their order follows standard network-security reasoning: unauthenticated
  public exposure raises the score, authentication removes the increase, an internal position lowers the
  score, and segmentation lowers it most. The offsets +0.75 and -0.75 are symmetric about zero, and the
  lowest offset, -1.5, is twice the magnitude of -0.75. The sizes are not derived. Four tiers are used
  instead of one internet-facing flag, because a flag cannot distinguish an authenticated public
  application from an open port, or an internal service from a segmented one. The fit record states the
  decision not to fit the offset sizes and the events that reopen it.
- The exposure substitute base score: fitted. Twelve labeled exposure findings with no CVSS score (G91 to
  G102) support it, with Fleiss kappa 0.944 and no 2-2 split. Without a substitute these findings scored
  near zero, and the best thresholds fit 3 of 12, which under the fit rule (defined in the fit record)
  required a change to the model. At the thresholds of the initial fit all 12 classified exactly. At the
  final thresholds 11 of 12 classify exactly: G96 is a one-level overestimate, Disruptive predicted
  Debilitating, and none is an underestimate. The three negative controls (an intended HTTPS listener, a
  redirect listener and an internal-only SSH port) are Minimal.
- The deadline columns: transcribed. FedRAMP set the timeframes in VDR-TFR-PVR and the model copies them,
  so they carry no class. The cells were checked against the rule text.

## Overlap with every other input

- Tier offset and deadline column: the one real overlap, and it has a stated maximum. A
  Public-Unauthenticated asset receives +0.75 on the adjusted score and, without a scanner value, is
  inferred reachable, which selects the shorter column.
- Criticality: the classification measures asset value and the tier measures network position, at separate
  steps.
- Exposure substitute and tier offset: the substitute stands in for a missing CVSS score, and the tier
  offset is then added to it as to a CVSS base score. On a Public-Unauthenticated asset both express
  internet exposure. Ten of the twelve exposure findings are on Public-Unauthenticated assets, so the fit
  covered that case.
- The misconfiguration substitute cannot apply together with the exposure substitute, because one requires
  a reported port and the other requires none.
- Exploitability: reachability changes the deadline only for a finding that is likely exploitable. The two
  determinations are the two column axes that FedRAMP defines.
- Known threats, privilege and proximate vulnerabilities read no reachability.
- Detectability: discovery by internet probing is carried here (see the detectability dossier).
- Prevalence does not change the score.

## Position against the public frameworks

- CVSS: Attack Vector describes the access precondition of the vulnerability, not the network position of
  the asset. The model leaves it in the base score and adds the tier for the asset. The model does not use
  the Environmental Modified Attack Vector.
- SSVC: System Exposure is the closest analogue to the tiers, and SSVC uses it in the decision, not to
  change a severity score. The model is consistent with that: reachability mainly affects the deadline.
- EPSS has no reachability input.
- CISA KEV due dates do not depend on reachability. The model follows FedRAMP's matrix, and for a KEV
  finding the earlier of the matrix date and the CISA due date applies.
- FedRAMP VDR-TFR-PVR is the direct source of the deadline construction.

## Limits

1. The tier offset sizes are asserted. The fit tests them only in combination.
2. Reachability inferred from the exposure tier selects the deadline column in the same way as observed
   reachability.
3. A finding whose internet reachability is unknown is treated as not reachable and flagged, so it
   receives the longer deadline. A reader of a not-reachable deadline should check whether it rests on a
   determination or on the absence of one.
4. Whether reachability should affect the severity level more strongly, as SSVC weights exposure, is an
   open question. A larger effect would show exposure in the rating, and it would count reachability twice
   against the matrix.
5. Public-Authenticated and an asset with no tier have the same effect on the adjusted score (both 0.0). At
   a base score near 0 the +0.75 of Public-Unauthenticated approaches zero, because positive offsets are
   multiplied by the base score divided by 10.
6. The exposure substitute covers one case: no CVSS score, a reported port and observed reachability. The
   exposure set holds mostly Public-Unauthenticated assets. A finding with no CVSS score that meets neither
   substitute condition receives a base score of zero, a known false negative.
7. Internal or lateral reachability is not modeled.
8. The exposure labels come from the same AI-persona panel as the rest of the fit, with the limits that
   the fit record states.
