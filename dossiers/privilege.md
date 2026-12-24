# Privilege

This dossier documents the treatment of privilege, one of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.6 of the white paper
The PAIN Scale summarizes it. Its one constant, the privilege-gained offset, is not
fitted (Section 2.4 of the white paper). A constant that is not fitted is part of the model and has
no effect in version 3.0. The earlier model, the model before the change to the impact-if-exploited
reading, added offsets on the Privileges Required metric. They are not constants of the model, and
the thresholds of the model were fitted without them (Section 7.4 of the white paper).

## Definition

FedRAMP asks: "How much privileged authority or access is granted or can be gained from exploiting
the vulnerability?" (VER-EVA-EFA). The model reads privilege as the privileges that exploitation
gives, through the privilege-gained value. The value states how much control over the affected
component exploitation of the vulnerability gives, and it is Total or Partial.

The privilege-gained value is not the CVSS Privileges Required (PR) metric. PR measures the
privileges that exploitation needs, which is a fact about how an attacker reaches the
vulnerability. The rating estimates the impact if the vulnerability is exploited, so PR has no
offset of its own (Section 6.3 of the white paper). PR has its effect through the CVSS base score
and through two conditions of the exploitability test.

## Data Source

The privilege-gained value comes from the first of the following sources that has a value:

1. A value that an operator records for the vulnerability, with a reason.
2. The Technical Impact value that CISA records for the CVE in the CVE record, through its
   Vulnrichment program.

Technical Impact is a decision point of the Stakeholder-Specific Vulnerability
Categorization (SSVC). Its value is Total when exploitation gives the adversary total control over
the behavior of the software, or total disclosure of all information on the system that contains
the vulnerability. Its value is Partial when exploitation gives limited control or limited disclosure.
A Technical Impact value of Total gives the privilege-gained value Total, and a value of Partial
gives Partial. A finding with neither source has no privilege-gained value and is marked as such,
and the model treats it as Total.

The factor also reads the PR and User Interaction (UI) metrics of the CVSS vector, in the
exploitability test of the deadline calculation (see Formula).

## Formula

The privilege-gained offset of the value of the finding is added to the adjusted score (Equation 1
and Section 3.1, Step 6 of the white paper). The offset is added in full and is not multiplied by
the base score.

Table 1. Privilege-gained offsets in version 3.0.

| Privilege-gained value | Offset |
|---|---|
| Total | 0 |
| Partial | 0 |
| No value, treated as Total | 0 |

In version 3.0 the offset is zero for each value, so the privilege-gained value does not change the
adjusted score, and the treatment of a finding with no value has no effect on it.

The model does not have an offset on PR. PR enters the rating through the CVSS base score. It
enters the deadline calculation through two conditions of the exploitability test (Equation 8 of
the white paper), which select the column of the deadline matrix and add no offset:

- The low-friction condition holds for a CVSS v3.x vector with PR:N, UI:N and AC:L, and for a
  CVSS v4.0 vector with PR:N, UI:N, AC:L and AT:N.
- The seventh condition holds for an internet-reachable finding whose vector has PR:N and UI:N.

Both conditions read a CVSS v3.x or v4.0 vector that a source or a person supplied, and an assumed
vector does not satisfy them. A countermeasure that declares a change to PR does not give rating
credit and is not an input to the likely-exploitable determination (Section 3.1, Step 7 of the
white paper).

The earlier model added offsets on PR at Step 4 of the rating calculation: +0.5 for PR:N, 0.0 for
PR:L, -0.5 for PR:H, and -0.5 when PR is Low or High and UI is Required, beside the User
Interaction offset of +0.5 for UI:N. They were added in full and together, so a finding with PR:N
and UI:N received +1.0 and a finding with PR:H and UI:R received -1.0. Version 3.0 does not add
them. The change to the impact-if-exploited reading removed them with the other exploitability
offsets, because a fact about how an attacker reaches a vulnerability belongs to the two
determinations and not to the rating (Section 6.3 of the white paper).

## Class of Each Constant

The privilege-gained offset is not fitted. It is zero for each privilege-gained value in version
3.0 (Table 4 of the white paper). A constant that is not fitted has no effect in version 3.0, and a
tuning phase sets its value on the result of a study whose method is fixed before its data exist.
After version 2.0, a value changes only in a tuning release, after a study with an independent
reference has a result (Section 2.6 of the white paper).

The Privileges Required offsets of the earlier model were asserted. The offsets of +0.5 for PR:N
and -0.5 for PR:H were equal in size and opposite in sign, and data did not produce them (Section
6.3 of the white paper).

## Overlap With Other Inputs

- The CVSS base score: PR affects the rating through the base score only. The model has no offset
  on PR, so the rating does not weight PR a second time. The privilege-gained value is a separate
  input, the privileges that exploitation gives.
- Exploitability: the low-friction condition and the seventh condition of the exploitability test
  read PR and UI. They select the deadline column and add no offset, so the rating does not read
  PR outside the base score.
- Criticality and reachability: criticality describes the asset, and reachability describes the
  path from the internet to the finding. The privilege-gained value describes the vulnerability.
  They share no input.
- Known threats, proximate vulnerabilities, detectability and prevalence: none reads the
  privilege-gained value, PR or UI.

## Comparison With Public Frameworks

- CVSS 3.1: PR measures the privileges that exploitation needs. The model reads it through the base
  score and the exploitability test, and does not weight it again. CVSS has no metric for the
  privileges that exploitation gives.
- SSVC: its Technical Impact decision point states whether exploitation gives total or partial
  control. The model reads the value that CISA records as the second source of the
  privilege-gained value, and it uses the value and not the SSVC decision tree. Automatable is a
  condition of the exploitability test and not of this factor.
- BOD 26-04: Technical Impact is one of the four variables from which the directive sets the
  remediation timelines of federal agencies. The model reads the same value in the rating, through
  an offset of value zero in version 3.0, and selects the deadline from the FedRAMP matrix.
- EPSS and KEV: neither has a privilege dimension.

## Limitations

1. CISA records the Technical Impact value for a subset of CVEs, so many findings have no
   privilege-gained value and are treated as Total. The offset is zero in version 3.0, so the value
   does not change a rating (Section 8.3 of the white paper).
2. The privilege-gained offset is not fitted. A tuning phase sets its value, and no study has set
   it.
3. The model does not verify an operator value of the privilege-gained value or its reason.
4. A finding with no valid CVSS v3.x score and vector takes a converted vector, from its CVSS v4.0
   vector, or an assumed vector, from its reported severity, for its base score (Section 3.1,
   Step 1 of the white paper). The exploitability test reads the CVSS v4.0 vector and not the
   converted vector, and it does not read an assumed vector, whose PR is None.
