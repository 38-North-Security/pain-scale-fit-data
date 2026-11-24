# Proximate Vulnerabilities

This dossier documents the treatment of proximate vulnerabilities, one of the eight factors that
FedRAMP 20x rule VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.7 of
the white paper The PAIN Scale summarizes it. Every constant here is asserted (Section 2.4 of the
white paper): its sign and order are reasoned and published, and its size is not derived. The fit
record (FIT_RECORD.md) holds the threshold fit, which was run with these constants in place.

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
and version, and the CVSS vector. The weakness class is the one that NVD marks as primary for the
CVE, or else the first one listed. The product name and version come from the scan source.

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

## Class of Each Constant

The density offset of +0.25, at five neighbors, is asserted. Co-location supports other evidence
and is not primary evidence about the finding, so it has the smallest offset: 0.25, half of the
0.5 of the exploitability and privilege offsets. Five marks an asset with clearly many serious
vulnerabilities, not the two or three that an ordinary asset has. Two alternatives were rejected.
An offset that grows with the count was rejected because it has no maximum and no fit can set it.
A count of three was rejected because it would apply to too much of a typical estate.

The chained-path offset of +0.5 is asserted. It is the largest proximate offset, because a
concrete path to remote root access differs in kind from density. Findings G87 to G90 of the main
labeled set meet this condition, and the panel labeled all four unanimously. The labels show that
the resulting severity levels are acceptable with the offset in place. They do not fit the 0.5.

The qualification of a pair member has two parts. A member of low or informational severity is too
weak to show a real chain, and a local attack vector on the RCE member gives no remote entry
point.

The cluster offset of +0.25, at three siblings, is asserted. Three is the smallest count that
indicates a pattern and not chance.

The fit record states the decision not to fit the offset sizes and the three events that reopen
it.

## Overlap With Other Inputs

- The severity of the scored finding: the counts exclude the vulnerability of the scored finding,
  and the offsets are not multiplied by its base score. Its severity is counted once, in its base
  score, and the other vulnerabilities on the asset are counted once, here.
- Criticality and reachability: those factors score the value of the asset and its network
  position. This factor scores the other vulnerabilities on the asset. A critical asset with many
  findings receives both, because FedRAMP's factor list names the factors separately.
- Exploitability and privilege: those read the vector and the EPSS percentile of the scored
  finding. This factor reads facts about the other findings on the asset.
- Known threats: the ransomware campaign flag is counted for the scored finding there. No proximate
  offset reads the flag on neighbors, so it is not counted twice.
- Within this factor: all three conditions can hold for one finding, +1.0 in total. That is the
  stated maximum.
- The cross-tenant data-access term: it reads the declared class of the finding and the High
  confidentiality requirement, which no proximate condition reads. A finding can carry both. No
  labeled finding tests that combination.
- Detectability and prevalence: neither changes the score.

## Comparison With Public Frameworks

- CVSS 3.1: it has no proximate or chaining metric. Its User Guide treats the scoring of a chain
  as an exercise for the analyst, outside the formula. The model automates a narrow part of it,
  because FedRAMP's factor list asks for the interaction.
- SSVC: it has no decision point for co-located or interacting vulnerabilities. The consideration
  of exploit chains under Automatability is the nearest idea.
- EPSS and KEV: each describes one CVE at a time, with no co-location input.

The public frameworks do not score co-location, which is why every constant of this factor is
asserted.

## Limitations

1. A proximate offset is computed from facts about the asset and is added to every open finding on
   it. The total effect of one condition is its offset times the number of open findings on the
   asset, and each member of a chained pair receives the offset that the pair creates. No limit
   per asset applies.
2. Only findings on the same asset are read. Adjacency between assets (the same subnet, the same
   trust zone) is not modeled.
3. The model reads one weakness class per CVE. A CVE with several weaknesses contributes one, and
   the qualification of a pair rests on that one value.
4. The cluster condition needs both a product name and a version. It cannot hold for a source that
   reports neither.
5. The qualification of a pair reads severity and attack vector only. It does not read PR, UI, AC,
   exploitation evidence on the members, or age. An RCE member with no CVSS vector never
   qualifies.
6. Every size is asserted.
