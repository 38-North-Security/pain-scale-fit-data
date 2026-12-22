# Detectability

This dossier documents the treatment of detectability, one of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.4 of the white paper
The PAIN Scale summarizes it. Its class is "carried by an adjacent factor" (Section 2.4 of the
white paper): the factor has no term of its own, because other factors already score the parts of
it that can be scored. This dossier is the survey behind that class.

## Definition

FedRAMP defines detectability as "How easy is it for a threat actor to become aware of the
vulnerability and how likely is that?" (VER-EVA-EFA). The model reads it as a property of the
attacker's side: given that the vulnerability is present, how likely an adversary is to find it
through internet scanning, banner fingerprinting, public disclosure or reconnaissance.

Detectability is not coverage by the provider's own scanners. Whether the provider's scanners see
a finding measures the visibility of the provider, not of the attacker. A vulnerability that the
provider's scanners miss can be easy for an attacker to find (an exposed version banner). A
vulnerability that the provider sees at once can be nearly invisible from outside (an internal
library behind three network layers).

## Data Source

The factor has no data source. The survey evaluated eight candidate source categories against
three questions: what the source measures, whether it measures discoverability from the attacker's
side, and whether it is independent of a factor that is already scored. A category qualifies only
if the answer to each of the last two questions is yes. Table 1 gives the outcome for each
category.

Table 1. Candidate sources of a detectability term and the outcome of their evaluation.

| Candidate source | Outcome |
|---|---|
| CVSS vector components (AV, AC, PR, UI) | Attacker-side, but they describe the attack, not the discovery. The exploitability and privilege factors already carry them. They enter the CVSS base score, the exploitability test reads PR, UI and AC, and the internet-reachable determination reads AV and UI. |
| EPSS score and percentile | Discoverability is an inseparable input to EPSS. The model already reads the EPSS percentile, as a condition of the exploitability test in the deadline calculation. |
| KEV and the ransomware campaign flag | Evidence that discovery already happened, not of how easy discovery is. KEV membership is the known-threats factor. The model does not read the flag. |
| Internet reachability and exposure tier | A precondition for discovery, not awareness of the specific vulnerability. This is the reachability factor. |
| External attack-surface observation (internet-wide scanning of the estate) | Attacker-side and substantially independent of the scored factors. Not used by the model. |
| The provider's own scanner telemetry | Defender-side by definition, so excluded. |
| Public-exploit and proof-of-concept feeds | A narrow partial proxy, mostly already in EPSS inputs and KEV. The model reads no separate feed. |
| Deception and honeypot signals | Evidence of attempts in the wild, with weak attribution to a single finding. Not used by the model. |

Four categories are already used by other factors. Two are attacker-side and are not used. One is
a narrow proxy that is mostly already in EPSS and KEV. One fails the definition. No available
source is both attacker-side and independent.

## Formula

The factor has no formula. No step of the rating calculation and no part of the deadline
calculation computes detectability. The thresholds were fitted with no detectability term.

## Class of Each Constant

The factor has no constant. The class rests on the survey in Table 1 and on one matched pair that
the panel labeled. Probe findings G133 and G134 are identical except for one discoverability
attribute: an exposed version banner against a hidden one. Both had the panel label Disruptive
(one persona labeled the hidden one Narrow). The panel showed no difference that discoverability
explains. The pair is consistent with the decision but cannot settle it alone.

## Overlap With Other Inputs

Each part of FedRAMP's definition maps to a factor that already carries it (Table 2).

Table 2. The parts of attacker awareness and the factor that carries each.

| Part of attacker awareness | Carried by |
|---|---|
| Discovery by internet probing or scanning | Reachability: the internet-reachable determination, which selects the internet-reachable column of the deadline matrix |
| Awareness through public disclosure, exploit publication and discussion | Exploitability: the EPSS percentile condition of the exploitability test, because the EPSS inputs include exploit publication and public discussion |
| Awareness of active, publicly cataloged exploitation | Known threats: the KEV listing and the exploitation record, each a condition of the exploitability test |
| Targeted reconnaissance of the estate of one provider | Not carried. It needs attack-surface observation data mapped to assets. |

The CVSS vector metrics describe the attack and not its discovery, and the exploitability and
privilege factors carry them (Table 1). In the model, the reachability, exploitability and
known-threats factors affect the deadline and not the rating. The privilege factor has its effect
through the CVSS base score and the exploitability test (Section 6.3 of the white paper).

A separate detectability term built from the CVSS vector, EPSS, KEV or the exposure tier would
score the same evidence twice. Criticality, proximate vulnerabilities and prevalence read nothing
about discovery, so they cannot overlap.

## Comparison With Public Frameworks

- CVSS: Attack Vector and Attack Complexity are preconditions of the attack. CVSS has no metric for
  how likely an attacker is to find the vulnerability.
- SSVC: System Exposure is the analogue of the exposure tiers. The Exploitation decision point
  handles attacker awareness only through observed evidence, as the known-threats factor does, and
  the model reads the Exploitation value active that CISA records as an exploitation record. SSVC
  does not score discoverability as a likelihood.
- EPSS: it combines publicity and exploit availability into one exploitation probability.
  Discoverability is inside it and cannot be separated.
- FedRAMP: it gives the one-line definition quoted in this dossier and no scale or measurement
  method. None of CVSS, SSVC or EPSS scores the likelihood of discovery as a separate quantity,
  which supports the decision not to add a term without a source.

## Limitations

1. One part is not carried: targeted reconnaissance of the estate of one provider.
2. The overlap analysis is qualitative. No correlation study supports the judgment that a source
   repeats an existing factor. The judgment rests on what each source measures by definition.
3. The survey covers the sources available or known when it was done.
4. No term exists, so no fit evidence exists in either direction. A detectability term would be a
   new input, and a new input is a new major version of the model (Section 2.6 of the white
   paper). Its value would stay zero until a study with an independent reference set it.

The decision is reopened, and the survey is done again, when any of the following occurs:

1. An attacker-side source of discoverability data becomes available, such as attack-surface
   observation mapped to assets.
2. A distinct source of exploit publicity becomes available, clearly separate from the EPSS
   inputs, with coverage for each CVE.
3. FedRAMP publishes a measurement for the factor.
4. Panel labels vary with a discoverability attribute that the existing factors cannot express.
