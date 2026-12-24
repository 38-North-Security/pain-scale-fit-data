# Criticality

This dossier documents the treatment of criticality, the first of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.1 of the white paper The PAIN
Scale summarizes it. Each constant carries a class from Section 2.4 of the white paper. This dossier calls
the first class "fitted": the value was fitted to a labeled set by a documented procedure. The
fit record (FIT_RECORD.md) holds that procedure.

## Definition

FedRAMP asks how critical the affected part of the cloud service offering is. The model reads criticality
as the value of the asset that the finding is on, not as a property of the vulnerability. An asset can
carry one or more of seven classifications. Each classification carries two things, which have separate
functions:

1. A classification offset. It is added to the adjusted score at Step 2 of the rating calculation.
2. Confidentiality, integrity and availability requirements (CR, IR and AR), from FIPS 199 reasoning. The
   resolved requirements of the asset set the requirement weights of the base score at Step 1, and each
   weight is 1.0 in version 3.0. The requirements do not set a ceiling on the rating (Step 11).

The confidentiality requirement of the applied classification also decides whether the two declared-fact
terms apply (Step 6), and it is a condition of the critical assumed vector rule (Step 1). The step numbers
are those of Section 3.1 of the white paper.

## Data Source

The factor reads three inputs:

- Classification assignments on assets and asset groups. A classification assigned to the asset directly
  takes precedence over one assigned through a group. Among the remaining classifications, the one with the
  largest offset applies, and it is the applied classification.
- The classification table (Table 1).
- The requirements, resolved separately for confidentiality, integrity and availability from the first of
  the following sources that has a value:
  1. An override set on the asset.
  2. The strictest override among the groups that contain the asset.
  3. The highest value among the classifications of the asset.
  4. The FIPS 199 categorization of the system.
  5. Moderate.

The FIPS 199 categorization of a system is the highest value among the security categories of the types of
information on the system, so source 4 gives an asset that no override and no classification covers the
high-water mark of its system, which can overstate the requirements of that asset.

An asset that holds only metadata that the provider generates does not hold federal customer data under
FedRAMP's definition (FRD-FCD), so neither federal data store classification applies to it. It takes Fed
Processing when it is likely to affect the confidentiality, integrity or availability of federal customer
data that the cloud service handles, and Non-Fed Processing otherwise (Section 6.1 of the white paper).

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

The base score of a vector is computed from the CVSS v3.1 base equation with each of the Confidentiality,
Integrity and Availability values of the vector multiplied by the requirement weight of the resolved
requirement of the asset in that dimension, with one weight for High, one for Moderate and one for Low. The
impact sub score that the equation computes from the weighted values is limited to 0.915 (Section 4 of the
white paper). In version 3.0 each weight is 1.0, so the base score equals the CVSS v3.1 base score of the
vector, and the requirements change no rating through the weights.

The rating is the rating of the rating table for the severity level and the agency count (Equation 7 of
the white paper). An asset that serves one agency cannot rate N5, and an asset that serves more than one
agency rates N4 for a Disruptive finding and N5 for a Debilitating finding.

The model applies no agency-count ceiling (Section 3.1, Step 11 of the white paper). The earlier model, the
model before the change to the impact-if-exploited reading, applied one: a grade from the requirements of
the asset (5 for High on two or more objectives, 4 for High on exactly one, 3 for no High and at least one
Moderate, 2 for all Low) set the highest rating for more than one agency (N5, N4, N3 or N2), and the ceiling
did not lower a rating below the one-agency rating. Version 2.0 removed it, because VER-EVA-EPA gives one
rating for a severity level and more than one agency, and the rating table is transcribed from the rule
text, so the model applies no limit to it. Version 2.0 also removed the KEV minimum rating (see the
known-threats dossier).

## Class of Each Constant

The three thresholds are fitted. They are 0.1500, 0.3362 and 0.4714 on the normalized score, with a
normalizing maximum of 21.0 (Section 7.4 of the white paper). The earlier model used 0.1095, 0.3083 and
0.4924. The normalizing maximum is derived for the earlier model and kept unchanged as a fixed scale
constant. The fit record holds the labels, the fit and its statistics.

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
other factors already score the value of an asset as a point from which to reach other assets. In version
3.0 the rating does not read reachability apart from two rules, so of the factors in the rating only the
proximate offsets can add that value. If they do not, the -1.0 removes value that no other factor adds.

The requirements of each classification are asserted, from FIPS 199 reasoning. Boundary Asset, for example,
carries High confidentiality and integrity although it holds no federal data, because its compromise gives
access to the assets behind it. No rationale is recorded for each single value.

The requirement weights are not fitted. Each is 1.0 in version 3.0, and a tuning phase sets their values on
the result of a study. The candidate values are the weights of the security requirements in the CVSS v3.1
environmental equation, 1.5 for High, 1.0 for Medium and 0.5 for Low, and the fourth study of the
validation plan compares them with weights of 1.0 (Section 2.6 of the white paper).

Negative offsets apply in full, and no rule sets a minimum rating. A minimum was proposed, because a remote
code execution on a low-value asset is still serious. Probe finding G132, a severe finding on a low-value
segmented asset, was unanimous Narrow, the severity level that its score gives. That result is consistent
with the fit and comes from the same panel, so it is not an independent check. A finding that contradicts
G132 reopens the question.

## Overlap With Other Inputs

- Requirements and offset: the offset is the one input of this factor that changes the adjusted score of
  every finding on the asset. The confidentiality requirement of the applied classification changes it only
  when the conditions of a declared-fact term or of the critical assumed vector rule hold. The requirement
  weights read the resolved requirements and are 1.0 in version 3.0.
- Reachability: the exposure tier measures network position, not asset value. A public boundary appliance
  receives the Boundary Asset offset in the rating, and its tier is one source of its internet-reachable
  determination in the deadline.
- Exploitability, privilege, known threats and proximate vulnerabilities: exploitability and known threats
  add nothing to the rating, the privilege-gained offset is zero in version 3.0, and the proximate offsets
  describe the other findings on the asset. None of them is multiplied by the base score, so asset value
  cannot increase them.
- Agency count: it enters only through the rating table.
- Declared-fact terms: the public-data-exposure term and the cross-tenant data-access term read the High
  confidentiality requirement of the applied classification as a condition, not as a second offset. The
  critical assumed vector rule reads it in the same way.
- Countermeasure credit: it multiplies the whole adjusted score after the offsets and does not read the
  classification. It computes both base scores with the same requirement weights.
- Detectability and prevalence: neither changes the rating.

## Comparison With Public Frameworks

- CVSS: the Environmental metrics use the confidentiality, integrity and availability requirements as
  multipliers on the impact sub-scores. The model applies the requirement weights to the base equation and
  not to the environmental equation, with each weight 1.0 in version 3.0, and carries asset value as an
  additive offset with a stated maximum. With every requirement at Medium and no modified metric, the CVSS
  v3.1 environmental score differs from the base score for 80 of the 2,592 base vectors, each with Scope
  Changed, by 0.1.
- SSVC: Mission Impact and Human Impact are the closest analogue. The model follows their intent on a
  continuous score, not in a decision tree.
- EPSS: it takes no asset-value input, and the model reads it only in the exploitability test, which reads
  no asset value.
- CISA KEV: the due dates do not depend on asset criticality. The Remediation Timeframe Matrix has no
  asset-value axis.
- FIPS 199 and NIST SP 800-60: they are the source of the requirement vocabulary and of the rule that takes
  the highest value.

## Limitations

1. The offset sizes and the requirements of each classification are asserted, and the requirement weights
   are not fitted. Only the thresholds are fitted, and the scaling rule was selected by a parameter sweep.
2. The operator enters classification assignments, requirement overrides and agency counts, and the model
   does not verify them. Classifications and agency counts change ratings and deadlines. A requirement
   override changes no rating while each requirement weight is 1.0.
3. A classification assigned to an asset directly overrides a more critical classification assigned
   through a group.
4. The panel is four prompted AI-model personas, not four humans, and the accountable scoring owner ruled
   the 2-2 splits. The fit record states this in full.
5. An asset that serves no agency receives a simulated rating, computed with an agency count of one and
   labeled simulated (Section 3.1, Step 10 of the white paper), so its rating does not exceed N4. The basis
   is a FedRAMP staff reply, not rule text.
6. The fourth source of the requirements, the FIPS 199 categorization of the system, can overstate the
   requirements of an asset that no override and no classification covers.
