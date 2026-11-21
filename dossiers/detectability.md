# Detectability

This is the factor dossier for detectability, one of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.4 of the white paper
The PAIN Scale summarizes it. Its class is "considered, carried by adjacent factors" (section 1.1
of the white paper): the factor has no term of its own, because the parts of it worth scoring are
already scored by other factors. This dossier is the survey behind that class, and the class
follows from the survey.

## Definition

FedRAMP defines detectability as "How easy is it for a threat actor to become aware of the
vulnerability and how likely is that?" (VER-EVA-EFA). It is an attacker-side property: given that
the flaw is present, how likely an adversary is to find it, through internet scanning, banner
fingerprinting, public disclosure or reconnaissance.

It is not defender-side scanner coverage. Whether VER's own scanners see a finding measures the
provider's visibility, not the adversary's. A flaw the provider's scanners miss can be easy for an
attacker to find (an exposed version banner). A flaw the provider sees at once can be nearly
invisible from outside (an internal library behind three network layers).

## Data source

None. The survey asked three questions of eight candidate source categories. What does the source
actually measure? Is it attacker-side discoverability? Is it independent of a factor already
scored? A category qualifies only if it passes all three.

| Candidate source | Verdict |
|---|---|
| CVSS vector metrics (AV, AC, PR, UI) | Attacker-side, but about the attack, not the discovery. The exploitability and privilege signals already read them. |
| EPSS score and percentile | Discoverability is one hidden input to the EPSS model and cannot be separated from the score. VER already reads EPSS twice. |
| KEV and the ransomware flag | Evidence that discovery already happened, not a measure of how easy it is. This is the known-threats factor. |
| Internet reachability and exposure tier | A precondition to discovery, not awareness of the specific flaw. This is the reachability factor. |
| External attack-surface observation (internet-wide scanning of the estate) | The one attacker-side, largely independent source. VER does not ingest it. |
| VER's own scanner telemetry | Defender-side by definition. Excluded whatever its availability. |
| Public exploit and proof-of-concept feeds | A narrow partial stand-in that mostly collapses into EPSS inputs and KEV. VER ingests no separate feed. |
| Deception and honeypot signals | Evidence of attempts in the wild, which is known-threats ground, with weak attribution to one finding. VER does not ingest them. |

Four categories are already used by other factors. Two are attacker-side but not ingested. One is
a narrow stand-in that collapses into EPSS and KEV. One fails the definition. No available source is
both attacker-side and independent.

## Formula

None. No step of the impact calculation and no part of the deadline calculation computes
detectability. The fitted thresholds were fit with no detectability term.

## Provenance of every constant

There is no constant. The class rests on the survey above and on one matched pair the panel
labeled. G133 and G134 are identical except for one discoverability attribute: an exposed version
banner against a hidden one. Both came back disruptive by consensus (one narrow vote on the
hidden member). The panel showed no difference that discoverability explains. One pair cannot
settle the question alone. The survey carries the decision, and the pair is consistent with it.

## Overlap with every other signal

Read the other way, the survey is a coverage map. Each part of FedRAMP's definition maps to a
factor that already carries it:

| Part of attacker awareness | Carried by |
|---|---|
| Discovery by internet probing or scanning | Reachability: the exposure tier offset and the internet-reachable deadline column |
| Awareness through public disclosure, exploit publication and discussion | Exploitability: EPSS, whose inputs include exploit publication and public-awareness signals, through the EPSS top-band signal |
| Highest awareness: exploited in the wild and publicly cataloged | Known threats: the KEV floor and the ransomware signal |
| Targeted reconnaissance of one provider's own estate | Not carried. It needs attack-surface observation data mapped to assets. |

A separate detectability term built from the CVSS vector, EPSS, KEV or the exposure tier would
score the same evidence twice. Criticality, privilege, proximate vulnerabilities and prevalence
read nothing about discovery, so they cannot overlap.

## Position against the public frameworks

- CVSS: Attack Vector and Attack Complexity are exploit preconditions. CVSS has no metric for how
  likely an attacker is to find the flaw.
- SSVC: System Exposure parallels VER's exposure tiers. The Exploitation decision point handles
  attacker awareness only through observed evidence, as VER's known-threats factor does. SSVC does
  not score discoverability as a propensity.
- EPSS folds publicity and exploit availability into one exploitation probability. Discoverability
  is hidden inside it and cannot be separated.
- FedRAMP gives the one-line definition above and no scale or measurement method. None of CVSS,
  SSVC or EPSS scores discovery propensity as a separate quantity, which supports not inventing an
  unsourced term.

## Disclosed limits

1. The uncarried part is named: targeted reconnaissance of one provider's estate.
2. The overlap analysis is qualitative. No fitted correlation study backs the judgment that a
   source repeats an existing factor. It rests on what each source measures by definition.
3. The survey covers the sources available or known when it ran. It does not update itself.
4. No term exists, so no fit evidence exists in either direction. A detectability term would have
   to earn its size through a panel round and a refit before it moved a score.
5. Nothing in the scoring raises a reopen trigger by itself. A person must notice that one of the
   events below has occurred.

Any one of these events reopens the decision, and the survey is then run again:

1. VER ingests external attack-surface observation data mapped to assets.
2. VER adopts a validated exploit-publicity or disclosure feed that is clearly distinct from EPSS
   inputs, with coverage for each CVE.
3. FedRAMP publishes a measurement method for the factor.
4. Panel labels vary with a discoverability attribute that the existing factors cannot express.
