# Known Threats

This dossier documents the treatment of known threats, one of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.8 of the white paper
The PAIN Scale summarizes it. The factor has no constant in version 3.0, and the source of an
exploitation record is asserted (Section 2.4 and Table 20 of the white paper). The fit record
(FIT_RECORD.md) holds the threshold fit and states what it does not cover.

## Definition

FedRAMP asks: "How might already known threats leverage the vulnerability and how likely is that?"
(VER-EVA-EFA). The model reads known threats as evidence of confirmed exploitation. Two kinds of
evidence carry it:

1. Membership in the CISA Known Exploited Vulnerabilities (KEV) catalog, the U.S. government's
   record of vulnerabilities with reliable evidence of active exploitation.
2. An exploitation record: the SSVC Exploitation value active that CISA records for a CVE in the CVE
   record, which states that the vulnerability has been exploited. A record of public exploit code or
   of a proof of concept is not an exploitation record.

The exploitability factor holds the forecasts and judgments (EPSS, LEV, the CVSS vector and the
Automatable value), and the known-threats factor holds the confirmation (the KEV listing and the
exploitation record). Each indicator is assigned to one of the two factors.

The model reads known threats in the deadline calculation only. The rating reads no known-threat input,
because the rating estimates the impact if the vulnerability is exploited, and a record of exploitation
is a fact about exploitation and not about the effect on agencies (Section 6.8 of the white paper).

## Data Source

The factor reads three inputs:

- The CISA KEV catalog, from CISA's public feed.
- The CISA due date of each KEV entry.
- The SSVC Exploitation value that CISA records for the CVE in the CVE record. CISA is the only source
  of an exploitation record.

The earlier model, the model before the change to the impact-if-exploited reading, also read the
ransomware campaign flag that CISA sets on a KEV entry. The model does not read it.

## Formula

The factor acts in the deadline calculation through three rules (Section 5 of the white paper):

1. A KEV listing is the first condition of the exploitability test, and a finding in the KEV catalog is
   likely exploitable unless an operator determination with a reason and a current review date states
   otherwise. A VEX value of false does not apply to a KEV-listed finding.
2. An exploitation record is the sixth condition of the exploitability test. It makes the finding likely
   exploitable unless an operator determination or a VEX value applies, and it supplies no due date.
3. For a finding in the KEV catalog, the deadline is the earlier of the matrix date and the CISA due
   date. The CISA due date can shorten the deadline and cannot lengthen it. When a KEV entry has no
   published due date, the matrix date is used.

The deadline matrix reads the rating computed with the applied credit, for a finding in the KEV catalog
and for a finding that is not. Countermeasure credit can lower the rating of a KEV-listed finding as far
as N1, and the deadline follows the rating. The deadline is not later than the CISA due date, when the
KEV entry has one. The CISA due date also limits the deadline when an operator determination makes a
KEV-listed finding not likely exploitable.

A finding that an attestation rates N0 takes no timeframe of the matrix. A KEV listing does not block
the attestation, and a KEV-listed finding under the attestation keeps the CISA due date as its deadline,
because VDR-TFR-KEV applies the due date also to a vulnerability that has been fully mitigated. A
finding under the attestation that is not KEV-listed, or whose KEV entry has no due date, has no
remediation deadline while the attestation is in effect (Section 3.1, Step 10 of the white paper).

The model applies no KEV minimum rating (Section 3.1, Step 12 of the white paper). The earlier model
rated a KEV-listed finding N4 or higher, and N2 or higher when its validated credit was at least 0.50.
Version 2.0 removed that minimum, because a KEV listing records that exploitation occurred, which is a
fact about exploitation and not about the effect on agencies. A KEV listing acts in the deadline
calculation only.

The model adds no ransomware campaign offset. The earlier model added +0.25 to the adjusted score when
the CISA flag recorded known use of the KEV entry in ransomware campaigns. Version 2.0 removed the offset
with the other exploitability and threat offsets, because the rating estimates the impact if the
vulnerability is exploited (Section 6.3 of the white paper).

## Class of Each Constant

The factor has no constant in version 3.0. The source of an exploitation record is asserted and adds no
constant (Section 5 of the white paper). The CISA due date is a value that CISA sets for each CVE, and
the model reads it as published.

The earlier model held four asserted values in this factor: the minimum rating of N4, the validated
credit of 0.50 that relaxed it, the relaxed minimum of N2, and the ransomware campaign offset of +0.25.
Version 2.0 removed all four. On the 135 labeled findings, the earlier model at its thresholds classified
113 findings exactly with 22 overestimates without its KEV minimum rating, and 107 exactly with 28
overestimates with it. Neither row has an underestimate (Table 35 of the white paper).

The labeled sets contain no countermeasures, so no fit tests how credit lowers the rating of a KEV-listed
finding.

## Overlap With Other Inputs

- Exploitability: a KEV listing and an exploitation record are two of the seven conditions of the
  exploitability test, beside the forecasts and judgments that the exploitability factor holds. A
  KEV-listed finding often also reaches the EPSS percentile cutoff. The test is a disjunction, so a
  second condition that holds does not change the determination.
- KEV listing and exploitation record: CISA records an exploitation record also for a vulnerability that
  the KEV catalog does not list. Both satisfy the test, and only the KEV listing supplies a due date.
- Criticality: the rating reads no known-threat input, so asset value and a KEV listing do not interact
  in the rating. Version 3.0 applies neither the KEV minimum rating nor the agency-count ceiling of the
  earlier model.
- Countermeasure credit: it can lower the rating of a KEV-listed finding as far as N1, and the CISA due
  date bounds the deadline whatever the credit. An approved countermeasure that changes Attack Vector can
  make a KEV-listed finding not reachable, and the finding stays likely exploitable through its KEV
  listing.
- Reachability: a KEV-listed finding that is likely exploitable takes the internet-reachable column or the
  not-reachable column by its internet-reachable determination, and the CISA due date applies to either.
- Privilege and proximate vulnerabilities: neither reads KEV or the exploitation record for the scored
  finding, and no proximate offset reads them on other findings.
- Detectability: KEV carries the part of detectability that is awareness of active, publicly
  cataloged exploitation.
- Prevalence: it does not change the rating and does not enter the deadline.

## Comparison With Public Frameworks

- BOD 26-04: it requires federal agencies to remediate KEV-listed vulnerabilities within the timelines
  that CISA sets, and FedRAMP's VDR-TFR-KEV states that providers should remediate KEV-listed
  vulnerabilities according to the due dates in the KEV catalog. The model reads KEV status in the
  deadline calculation through the exploitability test and the CISA due date. It does not compute the
  timeline that the directive gives for an agency asset.
- SSVC: its Exploitation decision point takes the values none, poc and active. The model reads the value
  active that CISA records as an exploitation record, a condition of the exploitability test, and does not
  use the SSVC decision tree.
- EPSS: it is a forecast of exploitation. FIRST describes it as a complement to lists of confirmed
  exploitation such as KEV. The model keeps EPSS under exploitability and KEV here.
- CVSS: it carries threat evidence only in its optional Temporal (3.1) and Threat (4.0) metric
  groups, which most scanner feeds do not populate. The model reads the KEV catalog and the exploitation
  record directly, in the deadline calculation.

## Limitations

1. Known-threat evidence is the CISA KEV catalog and the exploitation record that CISA makes. The
   model reads no actor attribution, no sector targeting and no commercial threat intelligence.
2. A vulnerability exploited in the wild that the KEV catalog does not list, and for which CISA records
   no exploitation record, has no known-threat evidence in the model. It takes no CISA due date, and it is
   likely exploitable only through another condition of the test or by the default of the determination.
3. The model does not read how a KEV-listed vulnerability is exploited. A countermeasure that does not
   block the known method of exploitation therefore receives the same credit as one that does. For a
   KEV-listed finding, that credit can lower the rating as far as N1, and the deadline follows the rating
   and is not later than the CISA due date when the KEV entry has one.
4. An exploitation record supplies no due date, so a finding whose only known-threat evidence is an
   exploitation record takes the matrix date.
5. An operator determination can make a KEV-listed finding not likely exploitable. The model requires a
   reason and a review date and does not verify the reason. The CISA due date still limits the deadline.
6. Credit from countermeasures that a person has not approved can reach 0.50. That credit can lower a
   finding by up to two severity levels and lengthen its deadline, on a KEV-listed finding as on any
   other, and the deadline of a KEV-listed finding is not later than the CISA due date (Section 8.3 of the
   white paper).
