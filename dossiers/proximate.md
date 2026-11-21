# Proximate vulnerabilities

This is the factor dossier for proximate vulnerabilities, one of the eight factors that FedRAMP 20x
rule VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.7 of the white
paper The PAIN Scale summarizes it. Every constant here is asserted (section 1.1 of the white
paper): its sign and order are reasoned and published, and its size is not derived from anything.
The fit record (FIT_RECORD.md) holds the threshold fit these constants feed into.

## Definition

FedRAMP asks: "How does this vulnerability interact with previously detected vulnerabilities,
especially partially or fully mitigated vulnerabilities?" (VER-EVA-EFA). VER's reading: a finding
is more dangerous when it does not stand alone. VER models the interaction as co-location evidence
on the same asset. Three signals map to the definition:

- Density: the finding sits among other serious findings on the asset. An attacker who gains
  access anywhere on the asset has other ways in and onward.
- Chained path: a remote code execution (RCE) weakness and a local privilege escalation (LPE)
  weakness on one asset. An RCE neighbor turns a local escalation into remote root. This is the
  strongest interaction the definition describes.
- Product-family cluster: three or more sibling CVEs against one product and version. Exploits for
  them can be combined, and patching one CVE leaves its siblings.

The clause "especially partially or fully mitigated vulnerabilities" is modeled. The neighbor set
holds the asset's open findings and its findings that are mitigated but still present.

## Data source

- The open findings on the asset, and the findings on it that are mitigated but still present.
  For each: severity, the weakness class (CWE), the product name and version, and the CVSS vector.
- The weakness class comes from NVD enrichment: the weakness NVD marks as primary, else the first
  listed one. Only the current path reads it.
- The product name and version come from the scan source.
- The facts are recomputed at every recalculation, so they are as fresh as the finding set.

## Formula

At step 5 of the impact calculation, each signal whose condition holds adds its offset once.

| Signal | Condition | Offset |
|---|---|---|
| Density | five or more distinct high or critical neighbor vulnerabilities on the asset | +0.25 |
| Chained path | a qualified RCE weakness and a qualified LPE weakness on the asset | +0.5 |
| Product-family cluster | three or more distinct sibling vulnerabilities on one product and version | +0.25 |

Counting rules:

- Both counts count distinct vulnerabilities, not finding rows. One vulnerability on five ports
  counts once.
- Both counts leave out the scored finding's own vulnerability. Five means five real neighbors and
  three means three real siblings.
- The product-family key ignores the case of the name and the version. A row without both is left
  out of every family.
- RCE weaknesses: CWE-78, 89, 94, 77, 787, 119, 416, 502, 917 and 434. LPE weaknesses: CWE-269,
  264, 732 and 274.
- A pair member qualifies only at medium severity or above. The RCE member must also have a CVSS
  vector that parses to a network attack vector. An empty or unknown severity, or a missing or
  unparseable vector on the RCE member, qualifies nothing.

The offsets are flat: they never scale with severity. The three signals stacked on one asset give
+1.0, which is this factor's share of the normalizing maximum of 21.0. No signal is a discount. A
mitigated finding widens the evidence but is never scored itself.

A fourth signal, a stale asset outside its rescan window, exists with a placeholder +0.25 and is
turned off. It is not part of the normalizing maximum and carries no weight in the published fit.

## Provenance of every constant

- +0.25 for density, at five neighbors: asserted. Co-location is supporting context, not primary
  evidence about the finding, so it takes the smallest step: 0.25, half the 0.5 step of the
  exploitability and privilege signals. Five marks a clearly bad neighborhood rather than the two or three findings a normal
  asset collects. Two alternatives were rejected: an offset that grows with the count, because it
  has no bound and no fit can set it; and a threshold of three, because it fires on too much of a
  typical estate.
- +0.5 for the chained path: asserted. The strongest proximate evidence takes the largest step,
  because a concrete path to remote root is different in kind from density. Golden vectors G87 to
  G90 exercise this signal, and the panel labeled all four unanimously. The labels show that the
  resulting words are acceptable with the offset in place. They do not fit the 0.5.
- The member qualification: a low or informational member is too weak to show a real chain. A
  local attack vector on the RCE member gives no remote entry point. The qualification did not
  change the offset, the condition text or the fitted figures.
- +0.25 for the cluster, at three siblings: asserted. The same 0.25 step. Three is the smallest
  count that reads as a pattern rather than chance.
- The density signal's cap of 1.0: asserted. It cannot bind while each signal fires once at most.
- The fit record states the decision not to fit the offset sizes and its three reopen triggers.

## Overlap with every other signal

- The finding's own severity: the counts leave out the scored finding's own vulnerability, and the
  offsets never scale with its severity. Its severity counts once, in its base score, and its
  neighborhood counts once, here.
- Criticality and reachability: those score what the asset is and where it sits. Proximate scores
  what else is wrong with it. A critical asset with many findings takes both, as FedRAMP's factor
  list names the two factors separately.
- Exploitability and privilege: those read the scored finding's own vector and EPSS. Proximate
  reads facts about the asset's other findings.
- Known threats: the ransomware flag is counted for the scored finding there. No proximate signal
  reads ransomware on neighbors, so it is not counted twice.
- Within this factor: the three signals can all fire on one finding, +1.0 in all. That is the
  budgeted maximum.
- The cross-tenant term reads the finding's declared class and the High confidentiality
  requirement, which no proximate condition reads. A finding can carry both. No labeled vector
  tests that combination.
- Detectability and prevalence: neither changes the score.

## Position against the public frameworks

- CVSS 3.1 has no proximate or chaining metric. Its User Guide treats chained scoring as an analyst
  exercise outside the formula. VER automates a narrow slice of it, because FedRAMP's factor list
  asks for the interaction.
- SSVC has no decision point for co-located or interacting vulnerabilities. Automatability's
  consideration of exploit chains is the nearest idea.
- EPSS and KEV are strictly per CVE, with no co-location input.

VER goes furthest beyond the public frameworks here, so these constants rest most fully on judgment.

## Disclosed limits

1. Fan-out. A proximate offset comes from facts about the asset and applies to every open finding
   on it. A signal's total effect is its offset times the number of findings on the asset, and the
   members of a pair each take the offset they create together. No per-asset budget limits this.
2. Same asset only. Adjacency across assets (same subnet, same trust zone) is not modeled.
3. One weakness class per CVE. A CVE with several weaknesses contributes one, and pair
   qualification rests on that one value.
4. The cluster needs both a product name and a version. Sources without them cannot fire it.
5. Pair qualification reads severity and attack vector only. It does not read PR, UI, AC,
   exploit evidence on the members, or age. An RCE member with no CVSS vector never qualifies.
6. The turned-off stale-asset signal has two named defects: it treats a missing last-seen time as
   never stale, which inverts its premise, and it uses one fixed 14-day window.
7. Every size is asserted.
