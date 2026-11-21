# Privilege

This is the factor dossier for privilege, one of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.6 of the white paper
The PAIN Scale summarizes it. Every constant here is asserted (section 1.1 of the white paper):
its sign and order are reasoned and published, and its size is not derived from anything. The fit
record (FIT_RECORD.md) holds the threshold fit these constants feed into.

## Definition

FedRAMP asks: "How much privileged authority or access is granted or can be gained from exploiting
the vulnerability?" (VER-EVA-EFA). VER approximates this with the authentication precondition an
attacker must meet before exploitation, read from the CVSS 3.x Privileges Required (PR) metric. A
flaw that needs no account is riskier than one that needs an administrator account: more attackers
can reach it, and the gain in authority is larger. This is a deliberate stand-in. PR measures the
privileges required, not the privileges gained (see Disclosed limits).

## Data source

- The CVSS 3.x base vector stored on the vulnerability. VER reads PR and User Interaction (UI)
  from it.
- An empty or unparseable vector gives no PR and no UI value. Then no privilege signal fires and no
  offset applies. VER does not guess a value.
- The vector is set at ingest from the scanner or the CVE source. It does not decay. A rescan that
  reports a new vector updates it.

## Formula

At step 4 of the impact calculation, each signal whose condition holds adds its offset to the
adjusted scalar. Signal offsets are never scaled by severity, because the evidence is about the
finding, not the asset.

| Signal | Condition | Offset |
|---|---|---|
| No privileges required | PR:N | +0.5 |
| High privileges required | PR:H | -0.5 |
| Low privileges required | PR:L | 0.0 |
| Privileges and interaction both required | PR is not N and UI is not N | -0.5 |

The signals stack. A finding with PR:N and UI:N collects +0.5 here and +0.5 from the no-interaction
signal (see the exploitability dossier), +1.0 in all. A finding with PR:H and UI:R collects -0.5
and -0.5, -1.0 in all. The signals in this table move the scalar by -1.0 to +0.5: the -1.0 is PR:H
together with the combined PR and UI discount, and the +0.5 is PR:N.

Four richer signals exist with placeholder weights and are turned off. They derive a role and an
interaction initiator from the vector: PR:N reads as unauthenticated, PR:L as user and PR:H as
privileged; UI:R reads as client, and otherwise a network or adjacent attack vector reads as
listener.

| Signal | Placeholder offset |
|---|---|
| Unauthenticated role | +0.5 |
| Privileged role | -0.5 |
| Listener initiator | +0.5 |
| Client initiator | -0.25 |

They carry no weight in the published fit. Turning them on means turning off the raw PR and UI
signals in the same step, so the same dimension is never counted twice.

## Provenance of every constant

- +0.5 and -0.5 for PR:N and PR:H: asserted. The unit is 0.5, which moves a finding about a
  quarter of a severity band. The two are symmetric, so the unauthenticated lift and the
  administrator discount weigh the same. Two alternatives were rejected. Reusing CVSS's own PR
  weighting adds nothing, because it is already inside the base score. A larger +1.0 would let
  privilege alone cross a whole N band without other evidence.
- 0.0 for PR:L: the explicit neutral midpoint. It is a signal so that the treatment of every PR
  value is visible.
- -0.5 for both required: when an account and a victim action are both required, the set of
  practical attackers shrinks more than either precondition alone suggests. The same 0.5 unit.
- The four placeholder weights copy the raw signals they replace. The client initiator is softer
  than the raw UI discount by choice. They are turned off because no fit has set them.
- The fit record states the decision not to fit the offset sizes and its three reopen triggers. The
  golden set ran with these offsets active, so a badly wrong size makes the threshold fit worse.
  That checks the sizes in combination, not one by one.

## Overlap with every other signal

- The CVSS base score: PR already lowers the exploitability part of the base score, so the +0.5 on
  PR:N weights again a metric the base has partly counted. This is a deliberate double count.
  FedRAMP names privilege as its own factor, so VER weights it separately where a reader can see
  it, rather than leaving it inside the base score.
- Exploitability: the PR signals carry both the exploitability factor and this one. It is one
  mechanism under two names. The no-interaction signal belongs to exploitability; it appears here
  only because the combined discount reads UI.
- The low-friction arm of the deadline trigger also reads PR (PR:N and UI:N and AC:L). That feeds
  the likely-exploitable determination, not an impact offset, so the score does not count PR twice.
- The placeholder role and initiator signals repeat PR and UI by construction. They are never on
  together with the raw signals.
- Criticality and reachability: those offsets are about the asset. These are about the finding.
  No shared input.
- Known threats, proximate vulnerabilities, detectability and prevalence: none reads PR or UI.

## Position against the public frameworks

- CVSS 3.1: VER reads PR and UI and weights them again on top of the base score. The reason is
  that FedRAMP names privilege as a separate factor. Left inside the base, it could not be audited
  or tuned on its own.
- SSVC has no privilege decision point. Automatability and Value Density cover part of the same
  ground (how cheap and rewarding exploitation is), but no decision point asks what authority is
  gained. This treatment goes beyond SSVC because FedRAMP's factor list asks for it.
- EPSS and KEV have no privilege dimension.

## Disclosed limits

1. Required, not gained. CVSS PR measures the privileges required to exploit. FedRAMP asks about
   the authority gained. VER uses the inverse of "required" as the stand-in, plus what CVSS Scope
   and the impact metrics already carry in the base. A finding that needs low privilege but grants
   root is under-described. The placeholder role signal derives from PR too, so it adds vocabulary,
   not evidence. No measure of privileges gained exists.
2. Every size is asserted. The fit sets the thresholds given these sizes, not the sizes.
3. Keeping the placeholder signals and the raw signals apart is an operating rule. Nothing
   mechanical stops a configuration that turns on both.
4. A finding with no CVSS vector gets no privilege treatment and no estimate.
