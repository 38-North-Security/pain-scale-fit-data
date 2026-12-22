# Proximate Vulnerabilities

This dossier documents the treatment of proximate vulnerabilities, one of the eight factors that
FedRAMP 20x rule VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.7 of
the white paper The PAIN Scale summarizes it. Its three offsets and the minimum severity of a
chained-pair member are asserted (Section 2.4 of the white paper). The sign and order of each are
reasoned and published, and its size is not derived. Its limit per asset is not fitted. The limit
is part of the model and is not applied in version 2.0. The fit record (FIT_RECORD.md) holds the
threshold fit, which was run with the three offsets in place.

## Definition

FedRAMP asks: "How does this vulnerability interact with previously detected vulnerabilities,
especially partially or fully mitigated vulnerabilities?" (VER-EVA-EFA). The model reads the
factor as co-location evidence: a finding is more severe when other vulnerabilities are present on
the same asset. Three conditions add offsets:

- Density: the asset has many other serious vulnerabilities. An attacker who gains access anywhere
  on the asset has other ways to continue.
- Chained path: a remote-code-execution (RCE) weakness and a local-privilege-escalation (LPE)
  weakness on one asset. Together they give a path to remote root access. This is the strongest
  interaction that the definition describes.
- Cluster: three or more sibling CVEs against one product and version. Exploits for them can be
  combined, and a patch for one CVE leaves the others.

The clause "especially partially or fully mitigated vulnerabilities" is modeled. The neighbors
include findings that are mitigated but still present, as well as open findings.

## Data Source

The factor reads the open findings on the asset, and the findings on it that are mitigated but
still present. For each finding it reads the severity, the weakness class (CWE), the product name
and version, and the CVSS vector. The product name and version come from the scan source.

The weakness class is the Common Weakness Enumeration (CWE) entry of the vulnerability. It is the
CWE of the NVD record or, when the NVD record has none, the CWE of the CVE record, with the
container of the CVE Numbering Authority before the container that CISA adds. The CWE of the NVD
record is one CWE, the first CWE of a weakness entry that the NVD record designates Primary, or the
first listed CWE when no Primary entry holds one. The other entries are not read.

For the density offset and the chained-path offset, the severity of a vulnerability is the higher
of the severity that the scan source reported for the finding and the severity of its CVSS base
score on the CVSS v3.1 qualitative severity rating scale. A vulnerability with no base score takes
the reported severity.

## Formula

At step 5 of the rating calculation, each condition in Table 1 that holds adds its offset once.

Table 1. Proximate offsets.

| Condition | Offset |
|---|---|
| Five or more distinct neighbor vulnerabilities of high or critical severity on the same asset | +0.25 |
| A chained pair on one asset: a qualified RCE weakness and a qualified LPE weakness | +0.5 |
| Three or more distinct sibling CVEs against one product and version | +0.25 |

The counting rules are:

- Both counts measure distinct vulnerabilities, not finding records per port. One vulnerability on
  five ports counts once.
- Both counts exclude the vulnerability of the scored finding. Five means five other
  vulnerabilities, and three means three other CVEs.
- The product-and-version key ignores letter case. A finding without both a product name and a
  version belongs to no cluster.
- RCE weaknesses: CWE-78, 89, 94, 77, 787, 119, 416, 502, 917 and 434. LPE weaknesses: CWE-269,
  264, 732 and 274.
- A member of a chained pair qualifies only at medium severity or above. The CVSS vector of the
  RCE member must also parse to a network attack vector. No chained pair is formed when either
  member has an empty or unknown severity, or when the RCE member has no vector or a vector that
  cannot be parsed.

The offsets are not multiplied by the base score. Together they add at most +1.0, the share of
this factor in the normalizing maximum of 21.0. No proximate offset is negative. A mitigated
finding is counted as a neighbor but is not itself scored.

The model states a limit per asset on the count of open findings to which one proximate offset is
added. A proximate offset that a fact of the asset gives is added to at most that count of open
findings of the asset, taken in descending order of base score and, for equal base scores, in
ascending order of detection time. In version 2.0 the limit is not applied, so each offset is added
to every open finding of the asset.

## Class of Each Constant

The density offset of +0.25, at five neighbors, is asserted. Co-location supports other evidence
and is not primary evidence about the finding, so the density offset and the cluster offset are
the smallest of the three proximate offsets, at 0.25 each. Five marks an asset with clearly many
serious vulnerabilities, not the two or three that an ordinary asset has. Two alternatives were
rejected. An offset that grows with the count was rejected because it has no maximum and no fit can
set it. A count of three was rejected because it would apply to too much of a typical estate.

The chained-path offset of +0.5 is asserted. It is the largest proximate offset, because a
concrete path to remote root access differs in kind from density. Findings G87 to G90 of the main
labeled set meet this condition, and the panel labeled all four unanimously. The labels show that
the resulting severity levels are acceptable with the offset in place. They do not fit the 0.5.

The qualification of a pair member has two parts. A member of low or informational severity is too
weak to show a real chain, so the minimum severity of medium is asserted. A local attack vector on
the RCE member gives no remote entry point.

The cluster offset of +0.25, at three siblings, is asserted. Three is the smallest count that
indicates a pattern and not chance.

The limit per asset is not fitted. A constant that is not fitted is part of the model and has no
effect in version 2.0, and a tuning phase sets its value. After version 2.0, a value of this factor
changes only in a tuning release, after a study with an independent reference has a
result (Section 2.6 of the white paper).

## Overlap With Other Inputs

- The severity of the scored finding: the counts exclude the vulnerability of the scored finding,
  and the offsets are not multiplied by its base score. Its severity is counted once, in its base
  score, and the other vulnerabilities on the asset are counted once, here.
- Criticality and reachability: criticality scores the value of the asset in the rating, and
  reachability selects the deadline column from the network position of the asset. This factor
  scores the other vulnerabilities on the asset. A critical asset with many findings receives the
  classification offset and the proximate offsets, because FedRAMP's factor list names the factors
  separately.
- Exploitability and privilege: the exploitability test reads the vector, the EPSS percentile and
  the other exploitation evidence of the scored finding in the deadline calculation, and the
  privilege factor reads the privilege-gained value of its vulnerability. This factor reads facts
  about the other findings on the asset.
- Known threats: the KEV listing and the exploitation record of the scored finding are conditions
  of the exploitability test in the deadline calculation. No proximate offset reads a known-threat
  input of a neighbor.
- Within this factor: all three conditions can hold for one finding, +1.0 in total. That is the
  stated maximum.
- The cross-tenant data-access term: it reads the declared class of the finding and the High
  confidentiality requirement, which no proximate condition reads. A finding can carry both. No
  labeled finding tests that combination.
- Detectability and prevalence: detectability has no term, and the prevalence offset is zero in
  version 2.0, so neither changes the score.

## Comparison With Public Frameworks

- CVSS 3.1: it has no proximate or chaining metric. Its User Guide gives a method for a chain of
  vulnerabilities, a combined vector that takes the least restrictive exploitability metrics and
  the most impactful impact metrics of the chain. The model adds the fixed chained-path offset in
  place of such a chained vector, because FedRAMP's factor list asks for the interaction.
- SSVC: it has no decision point for co-located or interacting vulnerabilities. The consideration
  of exploit chains under Automatability is the nearest idea.
- EPSS and KEV: each describes one CVE at a time, with no co-location input.

The public frameworks do not score co-location for the density and cluster offsets, so no external
value exists for those two constants. That absence is a second reason they are asserted.

## Limitations

1. A proximate offset is computed from facts about the asset and, in version 2.0, is added to every
   open finding on it. The total effect of one condition is its offset times the number of open
   findings on the asset, and each member of a chained pair receives the offset that the pair
   creates. The model states a limit per asset on that number, and version 2.0 does not apply
   it (Section 8.2 of the white paper).
2. Only findings on the same asset are read. Adjacency between assets (the same subnet, the same
   trust zone) is not modeled.
3. The model reads one weakness class per CVE. A CVE with several weaknesses contributes one, and
   the qualification of a pair rests on that one value.
4. The cluster condition needs both a product name and a version. It cannot hold for a source that
   reports neither.
5. The qualification of a pair reads severity and attack vector only. It does not read PR, UI, AC,
   exploitation evidence on the members, or age. An RCE member with no CVSS vector never
   qualifies.
6. The offset sizes and the minimum severity of a pair member are asserted, and the limit per asset
   is not fitted.
7. A CWE records the cause of a weakness and not the effect of exploitation. A weakness of the RCE
   set therefore does not establish that exploitation gives code execution, and a weakness of the
   LPE set does not establish a gain of privilege.
