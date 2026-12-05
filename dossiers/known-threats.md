# Known Threats

This dossier documents the treatment of known threats, one of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.8 of the white paper
The PAIN Scale summarizes it. Every constant here is asserted (Section 2.4 of the white paper):
its sign and order are reasoned and published, and its size is not derived. The fit record
(FIT_RECORD.md) holds the threshold fit and states what it does not cover.

## Definition

FedRAMP asks: "How might already known threats leverage the vulnerability and how likely is that?"
(VER-EVA-EFA). The model reads known threats as evidence of confirmed exploitation. Two kinds of
evidence carry it:

1. Membership in the CISA Known Exploited Vulnerabilities (KEV) catalog, the U.S. government's
   record of vulnerabilities with reliable evidence of active exploitation.
2. The ransomware campaign flag: CISA's flag on a KEV entry that the vulnerability is known to be
   used in ransomware campaigns.

The exploitability factor holds the forecasts (EPSS, LEV and the CVSS vector), and the
known-threats factor holds the confirmations (KEV and its ransomware campaign flag). Each
indicator is assigned to one of the two factors.

## Data Source

The factor reads three inputs:

- The CISA KEV catalog, from CISA's public feed.
- The ransomware campaign flag, read from CISA's knownRansomwareCampaignUse field. CISA's values are
  "Known" and "Unknown". Only a positive value counts.
- The CISA due date of each KEV entry.

## Formula

The factor has three parts: the KEV minimum rating, the ransomware campaign offset and the
treatment of the deadline.

A finding in the KEV catalog rates N4 or higher. This KEV minimum rating adds nothing to the
adjusted score. It is a lower bound on the rating. It is applied after the agency-count ceiling
and takes precedence over it. The minimum depends on the validated credit, which is the
countermeasure credit computed over the human-approved countermeasures only (Section 3.1, Step 7
of the white paper):

- Validated credit below 0.50: the minimum is N4.
- Validated credit of at least 0.50: the minimum is N2. The finding receives the rating computed with
  the applied credit, but not lower than N2.

N4 is the default value. A deployment of the product can set another value or disable the
minimum, and the white paper specifies the default.

A positive CISA flag adds the ransomware campaign offset of +0.25 to the adjusted score at step 4
of the rating calculation. The flag exists only on KEV entries, so every finding that receives the
+0.25 also has the minimum rating. The offset places a finding associated with ransomware above
other KEV findings.

The deadline matrix reads the rating computed with the applied credit, for a finding in the KEV
catalog and for a finding that is not. Unapproved credit counts toward the applied credit up to the
limit of 0.50, so a KEV finding rated above its minimum rating can move down to that minimum, and
its deadline follows the rating. Unapproved credit does not lower a KEV finding below its minimum
rating, for two reasons. The minimum relaxes only on validated credit of at least 0.50. Once the
validated credit reaches 0.50, the applied credit equals the validated credit, so unapproved credit
adds nothing to the relaxed rating. The second reason holds because the limit on unapproved credit
(0.50) is not above the validated credit that relaxes the minimum (0.50). Without that validated
credit, the deadline of a KEV finding is therefore no later than the matrix date of the minimum
rating. For a finding in the KEV catalog, the deadline is the earlier of the matrix date and the CISA due date, so no credit moves the
deadline past the CISA due date. When a KEV entry has no published due date, the matrix date is
used.

## Class of Each Constant

The minimum of N4 is asserted. On FedRAMP's scale, N4 is a debilitating effect on one agency or a
disruptive effect on more than one. The minimum is a lower bound and not an offset, because an
offset can be cancelled by negative offsets, and an actively exploited finding is not to be rated
low. It is N4 and not N5 because KEV listing alone does not establish a debilitating effect on
more than one agency. G49 in the main labeled set, an unauthenticated KEV remote code execution on
an ancillary segmented asset, was a 2-2 split that the scoring owner ruled Disruptive. That ruling
is consistent with a lower bound for KEV findings.

The validated credit of 0.50 that relaxes the minimum, and the relaxed minimum of N2, are
asserted. Relaxing the minimum on an actively exploited finding needs strong evidence, so only
validated credit counts toward the 0.50. The relaxed minimum of N2 means that an actively
exploited finding is never rated Minimal.

The ransomware campaign offset of +0.25 is asserted. It is the smallest exploitability or threat
offset because the CISA flag overlaps with KEV and EPSS evidence.

The labeled sets contain no countermeasures, so no fit tests the 0.50. The fit record states the
decision not to fit the offset sizes and the three events that reopen it.

## Overlap With Other Inputs

- Exploitability: a KEV finding often also reaches the EPSS percentile cutoff, so it can receive the
  EPSS offset and the minimum rating. These are two kinds of evidence, a forecast and a
  confirmation. KEV membership also satisfies the exploitability test. That selects the deadline
  column and adds no offset, so the rating calculation counts KEV membership once.
- Ransomware and KEV: the flag exists only on KEV entries. The minimum rating does not change the
  adjusted score and the +0.25 does, so the two do not count the same evidence twice in the score.
- Criticality: the minimum takes precedence over the agency-count ceiling, because active
  exploitation outweighs asset value.
- Countermeasure credit: it affects this factor only through the relaxation of the minimum, and it
  cannot lower the minimum below N2.
- Reachability, privilege and proximate vulnerabilities: none reads KEV or the ransomware campaign
  flag for the scored finding. No proximate offset reads the flag on other findings.
- Detectability: KEV carries the part of detectability that is awareness of active, publicly
  cataloged exploitation.
- Prevalence: it does not change the score.

## Comparison With Public Frameworks

- BOD 26-04: it binds federal agencies to the KEV due dates regardless of CVSS score, and FedRAMP's
  VDR-TFR-KEV states that providers should meet the same dates. The model is consistent with this:
  the minimum does not depend on the score, and the CISA due date can shorten the deadline.
- SSVC: "Exploitation: active" is the same kind of evidence as KEV membership, and it moves SSVC
  toward its highest-priority outcomes. The N4 minimum has the same function on a rating scale.
- EPSS: it is a forecast of exploitation. FIRST describes it as a complement to lists of confirmed
  exploitation such as KEV. The model keeps EPSS under exploitability and KEV here.
- CVSS: it carries threat evidence only in its optional Temporal (3.1) and Threat (4.0) metric
  groups, which most scanner feeds do not populate. The model carries threat evidence in a minimum
  rating and one offset.

## Limitations

1. Known-threat evidence is the CISA KEV catalog and its ransomware campaign flag only. The model
   reads no actor attribution, no sector targeting and no commercial threat intelligence.
2. A vulnerability exploited in the wild but not listed in KEV receives no minimum rating. The EPSS
   offset is the only other evidence that can raise it.
3. The model does not read how a KEV-listed vulnerability is exploited. For a KEV-listed finding,
   unapproved credit can lower the rating only as far as the minimum rating, and the deadline
   follows the rating. Only validated credit of at least 0.50 relaxes the minimum, and the CISA
   due date bounds the deadline whatever the credit. These rules treat the credit of a
   countermeasure that blocks the known method of exploitation like any other credit.
4. The ransomware campaign rule compares the text of a CISA field. A change in CISA's vocabulary
   would change the offset.
5. The operator enters the KEV minimum rating setting, and a change to it changes the rating of
   every KEV finding.
6. Unapproved credit of up to 0.50 can lower the rating, and so lengthen the deadline, of a finding
   that is not listed in KEV, and of a KEV-listed finding rated above its minimum rating. The fit
   record states the credit limits in full.
