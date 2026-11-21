# Known threats

This is the factor dossier for known threats, one of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.8 of the white paper
The PAIN Scale summarizes it. Every constant here is asserted (section 1.1 of the white paper):
its sign and order are reasoned and published, and its size is not derived from anything. The fit
record (FIT_RECORD.md) holds the threshold fit and states what it does not cover.

## Definition

FedRAMP asks: "How might already known threats leverage the vulnerability and how likely is that?"
(VER-EVA-EFA). VER reads known threats as evidence of confirmed use: proof that real threat actors
already use the vulnerability. Two kinds of evidence carry it:

1. CISA Known Exploited Vulnerabilities (KEV) membership: the U.S. government's curated record of
   vulnerabilities with reliable evidence of active exploitation.
2. The ransomware campaign flag: CISA's flag on a KEV entry that the vulnerability is known to be
   used in ransomware campaigns.

Exploitability owns likelihood (EPSS, LEV and the CVSS vector); known threats owns confirmation (KEV
and the ransomware flag). Each signal is counted once, and both dossiers state the boundary the same way.

## Data source

- The CISA KEV catalog, synced daily from CISA's public feed. A finding for a CVE already in the
  stored catalog is flagged at ingest. A CVE newly added by CISA is seen at the next daily sync, so
  the delay for a new entry is about one day at worst.
- The ransomware flag reads CISA's knownRansomwareCampaignUse field. CISA's values are "Known" and
  "Unknown". Only a positive value counts.
- The CISA due date on each KEV entry. It refreshes at every sync. A catalog entry with no due date
  never clears a date already stored.

## Formula

The KEV floor. A KEV-listed finding is held at N4 or higher. The floor adds nothing to the scalar;
it clamps the rating. It applies after the breadth ceiling and overrides it. The validated credit
is the countermeasure credit computed over the human-approved countermeasures alone (section 3,
step 7 of the white paper).

- Validated credit below 0.50: the floor is N4.
- Validated credit at or above 0.50: the rating drops only to the severity the applied credit
  supports, and never below N2.

The floor level is set per tenant. The seeded default is N4. A tenant can turn the floor off, and
can set its level to any of N1 to N5. A level of N1 clamps nothing. The credit can only lower the
floor: a floor already set below N2 stays where it is.

The ransomware offset. A positive CISA flag adds +0.25 to the scalar at step 4 of the impact
calculation. The flag exists only on KEV entries, so every finding that takes the +0.25 is also
floored. The offset lifts a ransomware-linked KEV finding above a plain KEV finding.

The deadline. For a KEV-listed finding, the deadline calculation rates the same scalar with the credit
set to zero and no floor relaxation, so credit never lengthens a KEV finding's window. The due date is
the earlier of the matrix date and CISA's due date. For a finding not on KEV, the matrix reads the
credited rating.

## Provenance of every constant

- The floor at N4: asserted. On FedRAMP's scale, N4 is a debilitating effect on one agency or a
  disruptive effect on more than one. Confirmed active exploitation means the threat is real, so
  VER refuses to rate the finding below that band, whatever the offsets add up to. N5 was rejected:
  KEV listing alone does not show catastrophic effect on many agencies, and N5 has to be earned by
  evidence. A large offset was rejected: discounts can cancel an offset, and the intent is to
  refuse a low rating, not to move the score by a step. Golden vector G49, an unauthenticated KEV
  remote code execution on an ancillary segmented asset, split the panel 2-2 and was ruled
  disruptive. That ruling is consistent with a hard floor on KEV.
- The relaxation bar 0.50 and the bottom N2: asserted. Lifting the floor on an actively exploited
  finding takes strong evidence, so only validated credit counts toward the bar. An earlier gate
  paired the full credit with a yes-or-no "was anything approved?" check: an approved 5% countermeasure
  combined with an unreviewed 60% one reached a full credit of 0.62, of which 0.57 was not validated.
  The single validated-credit figure replaced it. The N2 bottom encodes "never minimal while actively
  exploited".
- The ransomware offset +0.25: asserted, the smallest step in the signal table. When it fires, the floor
  already carries most of the response, and a larger value would count that evidence again.
- The labeled sets carry no countermeasures, so no fit tests the 0.50 bar. The fit record states
  the decision not to fit the offset sizes and its three reopen triggers.

## Overlap with every other signal

- Exploitability: a KEV finding often also sits in the top EPSS band, so it can take the EPSS
  offset and the floor. These are two kinds of evidence, forecast and confirmation, not one signal
  twice. KEV also satisfies the likely-exploitable trigger. That feeds the deadline column, not an
  impact offset, so the score counts KEV once.
- Ransomware against KEV: the flag lives on KEV entries. The floor is a clamp with no scalar
  movement and the +0.25 is scalar movement, so they combine without repeating.
- Criticality: the floor overrides the breadth ceiling. Active exploitation outweighs asset value.
- Countermeasure credit: it touches this factor only through the floor relaxation above, and it
  cannot pass the N2 bottom.
- The legacy path: KEV membership is one of three kinds of evidence that let an N5 built from
  offsets stand.
- Reachability, privilege and proximate vulnerabilities: none reads KEV or the ransomware flag
  for the scored finding. No proximate signal reads ransomware on neighbors.
- Detectability: KEV is the "highest awareness" part of the detectability coverage map.
- Prevalence: it does not change the score.

## Position against the public frameworks

- CISA KEV practice: listing needs reliable evidence of active exploitation, and federal agencies
  must remediate KEV entries by CISA's due dates whatever the CVSS score. FedRAMP's VDR-TFR-KEV
  asks providers to meet the same dates. VER matches this: the floor does not depend on the score,
  and the CISA date bounds the deadline.
- SSVC: "Exploitation: active" is the same kind of evidence as KEV membership, and it pushes SSVC
  toward its highest actions. VER's N4 floor does the same on a rating scale.
- EPSS is a prediction of exploitation. FIRST describes it as a complement to confirmed-exploitation
  lists such as KEV. VER keeps EPSS under exploitability and KEV here.
- CVSS carries threat evidence only in its optional Temporal (3.1) and Threat (4.0) groups, which
  most scanner feeds leave empty. VER carries threat evidence in a floor and a dedicated signal,
  which can be audited per finding.

## Disclosed limits

1. Known threats means the CISA KEV catalog and its ransomware flag, and nothing else. No actor
   attribution, no sector targeting and no commercial threat intelligence is read. Earlier support
   for more feeds was removed rather than left half-built.
2. A vulnerability exploited in the wild but absent from the KEV list gets no floor. The EPSS
   signal is the only other evidence that can raise it.
3. A CVE newly added to the catalog is not treated as KEV for up to about one day.
4. The ransomware rule compares strings. A change in CISA's vocabulary would change the signal
   without notice.
5. The floor is a tenant setting, and one edit to it moves every KEV finding of that tenant. On a
   tenant scored under the fitted configuration (the tables, signals and terms the fit ran with), the
   integrity guard hashes the floor setting and recalculation fails closed after a change. On the
   legacy path no such guard exists. Every change to the floor writes an audit event.
6. After a sync adds an entry, a finding can carry the ransomware offset without the floor until its
   next recalculation.
7. Unapproved credit of up to 0.50 can lower the rating of a finding that is not on the KEV list.
   The fit record states the credit limits in full.
8. A read-only view rates a vulnerability across a group of assets (section 3 of the white paper). It
   applies no countermeasure credit, so the KEV floor never relaxes there: a KEV finding with a validated
   credit of 0.60 can rate N2 for the finding and N4 in that view. The view never stores a rating.
