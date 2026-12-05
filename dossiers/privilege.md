# Privilege

This dossier documents the treatment of privilege, one of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.6 of the white paper
The PAIN Scale summarizes it. Every constant here is asserted (Section 2.4 of the white paper):
its sign and order are reasoned and published, and its size is not derived. The fit record
(FIT_RECORD.md) holds the threshold fit, which was run with these constants in place.

## Definition

FedRAMP asks: "How much privileged authority or access is granted or can be gained from exploiting
the vulnerability?" (VER-EVA-EFA). The model approximates privilege with the authentication
precondition, read from the CVSS 3.x Privileges Required (PR) metric. A vulnerability that can be
exploited without an account is treated as more severe than one that requires an administrator
account, because more attackers can reach it and the increase in authority is larger. PR measures
the privileges required, not the privileges gained (see Limitations).

## Data Source

The factor reads one input, the CVSS 3.x base vector of the vulnerability. The model reads PR and
User Interaction (UI) from it. An empty vector, or a vector that cannot be parsed, gives no PR and
no UI value. No privilege offset then applies, and the model does not estimate one.

## Formula

At step 4 of the rating calculation, each condition in Table 1 that holds adds its offset to the
adjusted score. The offsets are added in full and are not multiplied by the base score, because
the evidence describes the finding and not the asset.

Table 1. Privilege offsets.

| Condition | Offset |
|---|---|
| Privileges Required is None (PR:N) | +0.5 |
| Privileges Required is Low (PR:L) | 0.0 |
| Privileges Required is High (PR:H) | -0.5 |
| Privileges Required is Low or High, and User Interaction is Required | -0.5 |

The offsets are added together. A finding with PR:N and UI:N receives +0.5 here and +0.5 from the
User Interaction offset (see the exploitability dossier), +1.0 in total. A finding with PR:H and
UI:R receives -0.5 and -0.5, -1.0 in total. The offsets in Table 1 change the adjusted score by
-1.0 to +0.5.

## Class of Each Constant

The offsets of +0.5 for PR:N and -0.5 for PR:H are asserted. An offset of 0.5 is about an eighth of
the width of a severity level in adjusted-score units. The two are symmetric. Two alternatives
were rejected. The weighting of PR inside CVSS adds nothing, because it is already in the base
score. A larger +1.0 would let privilege alone move a finding by about a quarter of the width of a
severity level without other evidence.

The offset of 0.0 for PR:L is the explicit neutral value. It is stated so that the treatment of
every PR value is visible.

The offset of -0.5 when both are required has this basis: a requirement for both an account and an
action by a user reduces the set of possible attackers by more than either precondition alone.

The fit record states the decision not to fit the offset sizes and the three events that reopen
it. The main labeled set was scored with these offsets in place, so a size that is far from
correct would make the threshold fit worse. That tests the sizes in combination, not one by one.

## Overlap With Other Inputs

- The CVSS base score: PR already affects the base score, so the +0.5 on PR:N weights again a
  metric that the base score has partly counted. The model weights it again because FedRAMP names
  privilege as a separate evaluation factor.
- Exploitability: the PR offsets serve both the exploitability factor and this one. The User
  Interaction offset belongs to exploitability. It appears here only because the combined offset
  reads UI.
- The exploitability test: its low-friction vector also reads PR (PR:N and UI:N and AC:L). That
  selects the deadline column and adds no offset, so the rating calculation does not count PR a
  third time.
- Criticality and reachability: those offsets describe the asset. These describe the finding.
  They share no input.
- Known threats, proximate vulnerabilities, detectability and prevalence: none reads PR or UI.

## Comparison With Public Frameworks

- CVSS 3.1: the model reads PR and UI and weights them again in addition to the base score,
  because FedRAMP names privilege as a separate factor.
- SSVC: it has no privilege decision point. Automatability and Value Density address part of the
  same question (how cheap and how rewarding exploitation is), but no decision point asks what
  authority is gained. This treatment goes beyond SSVC because FedRAMP's factor list asks for it.
- EPSS and KEV: neither has a privilege dimension.

## Limitations

1. The model measures the privileges required, not the privileges gained. CVSS PR measures the
   privileges required to exploit. FedRAMP asks about the authority gained. A finding that needs
   low privilege but grants root is under-described. The model has no measure of the privileges
   gained.
2. Every size is asserted. The fit sets the thresholds given these sizes, not the sizes.
3. A finding with no CVSS vector receives no privilege offset and no estimate.
