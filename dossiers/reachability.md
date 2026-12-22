# Reachability

This dossier documents the treatment of reachability, the second of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.2 of the white paper The PAIN
Scale summarizes it. Each constant carries a class from Section 2.4 of the white paper. This dossier calls
the first class "fitted": the value was fitted to a labeled set by a documented procedure. The
fit record (FIT_RECORD.md) holds that procedure.

## Definition

Two FedRAMP rules apply. VER-EVA-EFA (a SHOULD) asks the provider to consider reachability in context.
VER-EVA-EIR (a MUST) asks the provider to determine for each finding whether it is internet-reachable. The
model represents reachability in the deadline calculation. The internet-reachable determination selects
the column of the FedRAMP Remediation Timeframe Matrix, and the exposure tier of the asset is one source of
that determination. The rating calculation adds no exposure-tier offset (Section 3.1, Step 3 of the white
paper).

Reachability has a large effect on the deadline. Its effect on the rating is limited to two rules that read
facts that the exposure-tier offset of the earlier model also read: the public-data-exposure term, which
has a condition on the exposure tier, and the critical assumed vector rule, which has a condition on a
reported port. The earlier model is the model before the change to the impact-if-exploited reading. The
rating does not otherwise read reachability, because the rating estimates the impact if the vulnerability
is exploited, and for two further reasons (Section 6.2 of the white paper). The FedRAMP matrix already
selects the deadline by exploitability and reachability, so the deadline can be checked directly against
VDR-TFR-PVR. The matrix reads the rating as its row and reachability as its column, so a reachability fact
that also raised the rating would shorten the deadline twice.

## Data Source

The internet-reachable determination reads the following inputs (Section 5 of the white paper):

- A value that an operator set for the finding. An operator value of not reachable applies only when it
  has a reason and a review date. The review date is later than the day of the record and not more than
  365 days after it. After the review date the value does not apply.
- A scanner observation. When a scanner whose output is parsed directly reports internet reachability, for
  example a finding that asserts an internet gateway in the scanned path, the reported value is used and is
  recorded as observed. An observed determination is reset when the scanner evidence for it is removed.
- An internet-payload record, which an operator makes for an asset, with a reason, to state that the asset
  processes payloads that arrive from the internet.
- Forwarding paths. A forwarding path is a recorded path on which one asset passes the requests that it
  receives to a second asset, such as a load balancer to its targets or an API gateway to its backend.
- Exposure tiers, assigned to assets and asset groups. A tier assigned to the asset directly takes
  precedence over one assigned through a group.
- The CVSS v3.x or v4.0 vector that a source supplied, for its Attack Vector and User Interaction metrics.
- Countermeasures that a named person approved and that declare a change to Attack Vector, and approved
  payload-deflection countermeasures.

## Formula

The rating calculation adds no exposure-tier offset. The earlier model added the offset of Table 1, with a
positive offset multiplied by the base score divided by 10 and a negative one added in full. Version 2.0
removed it because the rating estimates the impact if the vulnerability is exploited (Section 3.1, Step 3
of the white paper). The tiers keep their implied reachability.

Table 1. Exposure tiers, their offsets in the earlier model, and the reachability that each tier implies.

| Exposure tier | Offset in the earlier model | Implied reachability |
|---|---|---|
| Public-Unauthenticated | +0.75 | Reachable |
| Public-Authenticated | 0.0 | Reachable |
| Internal-Routable | -0.75 | Not reachable |
| Restricted-Segmented | -1.5 | Not reachable |

The internet-reachable determination has two parts (Equation 10 of the white paper). The first part follows
the first of the following rules that applies:

1. When an operator set the reachability of the finding, that value is used. An operator value of not
   reachable applies only when it has a reason and a review date that has not passed. After the review
   date, the next rule that applies gives the value.
2. When a scanner observation reports internet reachability for the finding, the reported value is used.
3. When the asset has an internet-payload record that applies to the finding, the finding is inferred
   reachable, whatever the exposure tier of the asset.
4. When a chain of forwarding paths from an internet-reachable asset reaches the asset, the finding is
   inferred reachable. A chain starts at an asset that the other rules determine internet-reachable and
   visits each asset once, so a cycle of forwarding paths does not make an asset reachable by itself.
5. When the asset has an exposure tier, the value is inferred from the tier (Table 1).
6. Otherwise, reachability is unknown, the finding is determined reachable, and the finding is flagged.

The second part is the attack vector condition. A finding is internet-reachable only when the rules above
give reachable and its vector has the attack vector Network, or the attack vector Local with User
Interaction Required (CVSS v3.x) or with User Interaction Passive or Active (CVSS v4.0). A finding whose
attack vector is Adjacent or Physical, or Local with no user interaction, is determined not reachable,
also on an asset in a public exposure tier or with an internet-payload record. A finding with the attack
vector Local and no user interaction keeps the value reachable when an operator set it as reachable with a
reason that names the path of the payload. The condition holds for a finding with no CVSS vector that a
source supplied, and it applies to the value of each rule, also to the value that Rule 6 gives.

The attack vector condition reads the attack vector after an approved countermeasure that declares a change
to Attack Vector, when the declared value is later in the order Network, Adjacent, Local, Physical. A
scanner observation of reachable, an internet-payload record that applies to the finding and a chain of
forwarding paths that infers the finding reachable prevent that read, and an operator value of reachable
does not prevent it. For example, approved network segmentation changes the attack vector Network to
Adjacent, so a finding that it covers on an asset in a public exposure tier, with no internet-payload record
and no chain of forwarding paths into it, is determined not reachable. An approved payload-deflection
countermeasure stops the internet-payload record for the findings that it covers and ends a chain of
forwarding paths at the asset that it covers. Neither kind of countermeasure changes the rating. Their basis
is a note to VER-EVA-EIR, which states that a vulnerability should no longer be considered
internet-reachable once a control deflects the triggering payloads before the vulnerable resource processes
them.

The determinations select the deadline column. A finding that is not likely exploitable takes the
not-likely-exploitable column whatever its reachability. A likely-exploitable finding takes the
internet-reachable column when it is reachable and the not-reachable column otherwise. Section 5 of the
white paper gives the matrix by certification class (Table 19 of the white paper). Rows N2 to N5 of the
tables of Classes B, C and D are transcribed from VDR-TFR-PVR, and the model applies 192 days for N1 and for
every rating of a Class A deployment. A deployment with no class set takes Class C. When a combination of
inputs has no cell, the model assigns the shortest timeframe in the table of the certification class,
computed from the cells: 4 days for Class B, 2 days for Class C and 12 hours for Class D.

A finding with no valid CVSS v3.x score and vector and no CVSS v4.0 vector, and with a reported severity,
takes an assumed vector at Step 1 of the rating calculation. Its attack vector is network, and the reported
severity sets the impact metrics (fit record, section Assumed Vectors in Place of the Substitute Base
Scores). A finding of reported severity high that reports a port, is not a declared misconfiguration and is
on an asset whose applied classification has a High confidentiality requirement takes the critical vector
in place of the high vector. A finding with no reported severity takes no assumed vector and takes the
severity level Debilitating. The assumed vector replaced the exposure substitute base score, which gave an
internet-reachable finding with an observed open port a base score of 9.0 for a reported severity of
critical or high, 5.0 for medium, 2.0 for low and 0 for informational or unknown.

## Class of Each Constant

Rows N2 to N5 of the deadline matrix are transcribed. FedRAMP set the timeframes in VDR-TFR-PVR and the
model copies them, so they carry none of the five classes. The cells were checked against the rule text.
The N1 row of Classes B, C and D, the timeframe of Class A, the default certification class, the timeframe
for a missing combination and the longest review period of 365 days of an operator value of not reachable
are asserted. The rules of the determination add no constant, and the author assigned them (Section 5 of
the white paper).

The tier offsets of the earlier model were asserted. Their order followed the exposure of the asset, and
their sizes were assigned and not derived. Version 2.0 does not add them, because the rating estimates the
impact if the vulnerability is exploited (Section 6.2 of the white paper). Four tiers are used instead of
one internet-facing flag, because a flag cannot distinguish an authenticated public application from an
open port, or an internal service from a segmented one.

The exposure substitute base score was fitted, and the model no longer uses it. Twelve labeled exposure
findings with no CVSS score (G91 to G102) supported it, with Fleiss kappa 0.944 and no 2-2 split. Without a
substitute these findings scored near zero, and the best thresholds fit 3 of 12, which under the fit rule
(defined in the fit record) required a change to the model. At the thresholds of the initial fit all 12
classified exactly. The assumed vectors that replaced it are asserted. Under the earlier model at its refit
thresholds, 8 of the 12 classified exactly and none was an underestimate. G92 was a one-level
overestimate, and the three negative controls (an intended HTTPS listener, a redirect listener and an
internal-only SSH port), which have the panel label Minimal, classified one level above it, Narrow. Under
the model at its thresholds, 9 of the 12 classify exactly and none is an underestimate. G96 is a one-level
overestimate, and two of the three negative controls, G99 and G101, classify Narrow (Section 7.4 of the
white paper). The scanner reported the HTTPS listener G99 as informational, so it takes the vector of a low
severity.

## Overlap With Other Inputs

- Exposure tier in both calculations: the tier is one source of the internet-reachable determination and
  one condition of the public-data-exposure term. The term applies only to a declared misconfiguration that
  reports no port, on a Public-Unauthenticated asset whose applied classification has a High
  confidentiality requirement.
- Criticality: the classification measures asset value and the tier measures network position. The
  classification enters the rating, and the tier enters the deadline.
- Assumed vector: its attack vector is network, and it stands in for a missing CVSS score in the rating.
  The attack vector condition and the exploitability test do not read an assumed vector, so a finding with
  an assumed vector meets the attack vector condition as a finding with no CVSS vector does. Ten of the
  twelve exposure findings are on Public-Unauthenticated assets.
- Declared misconfiguration: a misconfiguration with no CVSS score takes the assumed vector of its reported
  severity and does not take the critical vector, whatever its port and reachability.
- Exploitability: reachability changes the deadline only for a finding that is likely exploitable. The two
  determinations are the two column axes that FedRAMP defines. The seventh condition of the exploitability
  test reads the internet-reachable determination, so the model computes reachability first, and an
  approved countermeasure that makes a finding not reachable also removes that condition for the finding.
- Privilege: the Privileges Required metric decides the seventh condition with the internet-reachable
  determination.
- Known threats and proximate vulnerabilities: neither reads reachability.
- Detectability: discovery by internet probing is carried here (see the detectability dossier).
- Prevalence: it does not change the rating and does not enter the deadline.

## Comparison With Public Frameworks

- CVSS: Attack Vector describes the access precondition of the vulnerability, not the network position of
  the asset. The model leaves it in the base score and reads it in the attack vector condition. The CVSS
  v3.1 User Guide scores with the attack vector Local a vulnerability in a component that receives
  malicious data from a separate component that received the data over a network, which is the reason for
  the operator exception for the attack vector Local. The model does not use the Environmental Modified
  Attack Vector. A declared change of the attack vector reaches only the attack vector condition and not
  the countermeasure credit.
- SSVC: System Exposure is the closest analogue to the tiers, and SSVC uses it in the decision, not to
  change a severity score. The model is consistent with that: reachability affects the deadline.
- BOD 26-04: its variable Asset Exposure states whether the vulnerable asset is publicly exposed. Its
  counterpart is the internet-reachable determination.
- EPSS: it has no reachability input.
- CISA KEV: the due dates do not depend on reachability. The model follows FedRAMP's matrix, and for a KEV
  finding the earlier of the matrix date and the CISA due date applies.
- FedRAMP: VDR-TFR-PVR is the direct source of the deadline construction. FedRAMP's definition of an
  internet-reachable vulnerability includes a resource that has no direct route to the internet and
  receives payloads triggered by internet activity, which the forwarding-path rule and the internet-payload
  record address.

## Limitations

1. The author assigned the rules of the determination, and a labeled finding does not test them.
2. Reachability inferred from the exposure tier, from an internet-payload record or from a chain of
   forwarding paths selects the deadline column in the same way as observed reachability.
3. A finding whose internet reachability is unknown is treated as reachable and flagged, so it receives the
   shorter deadline when the attack vector condition holds. A finding with unknown reachability whose vector
   has the attack vector Network, PR:N and UI:N also satisfies the seventh condition of the exploitability
   test, so a scan-source value of not exploitable does not move it to the not-likely-exploitable column.
4. The model infers that an asset in an internal exposure tier processes payloads from the internet only
   from a recorded chain of forwarding paths or from an internet-payload record. A finding on another such
   asset is determined not reachable until one is recorded.
5. The attack vector condition reads the path of a payload only from an operator value. A finding with the
   attack vector Adjacent or Physical stays not reachable also when a payload from the internet can trigger
   it through another component. A finding with the attack vector Local and User Interaction Required, or
   Passive or Active, keeps the value that the rules give, also when a payload from the internet cannot
   reach the user.
6. A finding with no CVSS score takes the assumed vector of its reported severity, so its reachability
   does not change its base score, and its port changes it only through the critical assumed vector rule.
   That rule reads a reported port and not observed reachability. An intended public listener whose
   scanner reported the severity informational takes the vector of a low severity: G99, panel label
   Minimal, classifies Narrow at the adjusted score 3.70, above the Narrow exposure finding G102 at 3.30, so
   no thresholds classify it Minimal without an underestimate. A finding with no reported severity takes no
   assumed vector and the severity level Debilitating. The exposure set holds mostly Public-Unauthenticated
   assets.
7. Internal or lateral reachability is not modeled. The model reads forwarding paths and no other path
   between assets, so a recorded path that permits a connection and does not forward requests does not
   make a finding reachable.
8. The model does not verify an operator value, a recorded forwarding path, an internet-payload record or
   that an approved countermeasure deflects every payload that arrives from the internet (Section 8.3 of the
   white paper).
9. The exposure labels come from the same AI-persona panel as the rest of the fit, with the limits that
   the fit record states.
