# Criticality

This dossier documents the treatment of criticality, the first of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.1 of the white paper The PAIN
Scale summarizes it. Each constant carries a class from Section 1.1 of the white paper. This dossier calls
the first class "fitted": the value was fitted to a labeled set by a procedure that a reader can rerun. The
fit record (FIT_RECORD.md) holds that procedure.

## Definition

FedRAMP asks how critical the affected part of the cloud service offering is. The model reads criticality
as the value of the asset that the finding is on, not as a property of the vulnerability. An asset can
carry one or more of seven classifications. Each classification carries two things, which have separate
functions:

1. A classification offset. It is added to the adjusted score at step 2 of the rating calculation.
2. Confidentiality, integrity and availability requirements (CR, IR and AR), from FIPS 199 reasoning. They
   set the agency-count ceiling at step 11, and they never lower a rating below the one-agency rating that
   the severity level gives.

The confidentiality requirement of the winning classification also decides whether the two declared-fact
terms apply (step 6).

## Data Source

The factor reads three inputs:

- Classification assignments on assets and asset groups. A classification assigned to the asset directly
  takes precedence over one assigned through a group. Among the remaining classifications, the one with the
  largest offset applies, and it is the winning classification.
- The classification table (Table 1).
- The requirements, resolved separately for confidentiality, integrity and availability from the first of
  the following sources that has a value:
  1. An override set on the asset.
  2. The strictest override among the groups that contain the asset.
  3. The highest value among the classifications of the asset.
  4. The FIPS 199 categorization of the system.
  5. Moderate.

## Formula

Table 1. Asset classifications, classification offsets and requirements.

| Classification | Offset | CR / IR / AR |
|---|---|---|
| Boundary Asset | +2.5 | High / High / Moderate |
| ID, Secrets & Control | +2.0 | High / High / High |
| Multi-Tenant Federal Data Store | +2.0 | High / High / High |
| Single-Tenant Federal Data Store | +1.0 | High / High / Moderate |
| Fed Processing | 0.0 | Moderate / High / Moderate |
| Non-Fed Processing | -1.0 | Low / Moderate / Moderate |
| Ancillary | -2.0 | Low / Low / Low |

Fed Processing has the neutral value 0.0, at which a finding is rated by its own base score. The highest
offset is +2.5 and the lowest is -2.0, so asset value can raise the adjusted score further than it can
lower it. A positive offset is multiplied by the base score divided by 10, and a negative offset is added
in full.

The requirements give a grade: High on two or more objectives is 5, High on exactly one objective is 4, no
objective High and at least one Moderate is 3, and all objectives Low is 2. Grade 5 permits N5 for more
than one agency, grade 4 permits N4, grade 3 permits N3 and grade 2 permits N2. The rating is the larger of
the one-agency rating and the smaller of the multi-agency rating and the ceiling (Equation 7 of the white
paper). The KEV minimum rating is applied after the ceiling and takes precedence over it (see the
known-threats dossier).

## Class of Each Constant

The three thresholds are fitted. They are 0.1095, 0.3083 and 0.4924 on the normalized score, with a
normalizing maximum of 21.0. The fit record holds the labels, the fit and its statistics.

The scaling rule was selected by a parameter sweep over seven candidate rules. The rules that scale
positive offsets only gave ordinal loss 10 against 11 and no underestimate, and the linear curve was
selected as the simplest of them.

The seven offset sizes are asserted. Each has a recorded rationale for its sign and its place in the order
(Table 2), and none has a derivation for its size. The choice of 2.5 and not 3.0 for Boundary Asset, for
example, has no basis. The main labeled set tests the sizes only in combination. The fit record states the
decision not to fit them.

Table 2. The rationale recorded for each classification offset.

| Classification | Rationale |
|---|---|
| Boundary Asset | Compromise gives access to every asset behind a trust-zone boundary at once. |
| ID, Secrets & Control | Compromise gives credentials or control directly. |
| Multi-Tenant Federal Data Store | One compromise exposes the federal data of many tenants. |
| Single-Tenant Federal Data Store | Federal data of one tenant only. |
| Fed Processing | Impact depends on the finding itself. Neutral value. |
| Non-Fed Processing | No federal data. Value only as a point from which to reach other assets. |
| Ancillary | No meaningful path to federal data or control. |

Two orderings are open to expert review. The first ranks the reach of a boundary asset (+2.5) above direct
access to credentials and control (+2.0). The second is the -1.0 for Non-Fed Processing, which assumes that
the reachability and proximate factors already score the value of an asset as a point from which to reach
other assets. If they do not, the -1.0 removes value that no other factor adds.

The requirements of each classification are asserted, from FIPS 199 reasoning. Boundary Asset, for example,
carries High confidentiality and integrity although it holds no federal data, because its compromise gives
access to the assets behind it. No rationale is recorded for each single value.

The grades and the ceiling are asserted. Their falsifiable anchor is the property that an asset whose
requirements are all Low cannot reach N5 through its agency count. The panel labeled severity levels and
never ratings, so the fit does not test the ceiling.

Negative offsets apply in full, with no minimum other than the KEV minimum rating. A minimum was proposed,
because a remote code execution on a low-value asset is still serious. Probe finding G132, a severe finding
on a low-value segmented asset, was unanimous Narrow, the severity level that its score gives. That result
is consistent with the fit and comes from the same panel, so it is not an independent check. A finding that
contradicts G132 reopens the question.

## Overlap With Other Inputs

- Requirements and offset: only the offset carries asset value into the severity level.
- Reachability: the exposure tier measures network position, not asset value. A public boundary appliance
  receives both the Boundary Asset offset and the Public-Unauthenticated tier offset.
- Exploitability, privilege, known threats and proximate vulnerabilities: their offsets are evidence about
  the finding or about the other findings on the asset. They are never multiplied by the base score, so
  asset value cannot increase them. The KEV minimum rating takes precedence over the ceiling, because
  active exploitation outweighs asset value.
- Agency count: it enters only through the rating table, and the ceiling limits only the multi-agency
  column of that table.
- Declared-fact terms: the public-data-exposure term and the cross-tenant data-access term read the High
  confidentiality requirement of the winning classification as a condition, not as a second offset.
- Countermeasure credit: it multiplies the whole adjusted score after the offsets and does not read the
  classification.
- Detectability and prevalence: neither changes the score.

## Comparison With Public Frameworks

- CVSS: the Environmental metrics use the confidentiality, integrity and availability requirements as
  multipliers on the impact sub-scores. The model uses them to set the agency-count ceiling, and carries
  asset value as an additive offset with a stated maximum.
- SSVC: Mission Impact and Human Impact are the closest analogue. The model follows their intent on a
  continuous score, not in a decision tree.
- EPSS: it takes no asset-value input, and the model keeps asset value out of its exploitability offsets.
- CISA KEV: the due dates do not depend on asset criticality. The Remediation Timeframe Matrix has no
  asset-value axis.
- FIPS 199 and NIST SP 800-60: they are the source of the requirement vocabulary and of the rule that takes
  the highest value.

## Limitations

1. The offset sizes, the requirements of each classification, the grades and the ceiling are asserted. Only
   the thresholds are fitted, and the scaling rule was selected by a parameter sweep.
2. The operator enters classification assignments, requirement overrides and agency counts. Each changes
   ratings and deadlines, and the model does not verify them.
3. A classification assigned to an asset directly overrides a more critical classification assigned
   through a group.
4. The panel is four prompted AI-model personas, not four humans, and the accountable scoring owner ruled
   the 2-2 splits. The fit record states this in full.
5. An asset that serves no agency receives a simulated rating, computed with an agency count of one and
   labeled simulated (Section 3.1, Step 10 of the white paper). The basis is a FedRAMP staff reply, not rule
   text.
