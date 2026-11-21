# PAIN Scale fit record

This record states how the three severity-word thresholds of the PAIN Scale were fit, how the fit was
attacked and fit again, and what the fit does and does not show. Section 7 of the white paper The PAIN Scale
summarizes it. The data and the fit code in this repository re-derive every figure here; the README says how.

## Terms

- Adjusted scalar: the number the impact calculation produces before normalization. Normalized scalar: the
  adjusted scalar divided by the normalizing maximum, clamped to 0 to 1.
- Panel: four prompted AI-model personas that label findings blind, one set at a time.
- Consensus: the strict majority of the four labels. A 2-2 split takes the owner's ruling.
- Under-call: the fit predicts a lower word than the consensus. Over-call: a higher word.
- Ordinal loss: the sum over all findings of the band distance between the predicted and consensus words.
- Leave-one-out: refit with each finding held out in turn, and report the share of held-out findings exact.
- Fit rule: a labeled set that no thresholds can fit forces a change to the equation, never a relabel or a wider tolerance.
- Classes: section 1.1 of the white paper. This record calls its first class "fitted".

## The panel

The four personas are a strict 3PAO lens, a mission-owner lens, an offensive red-team lens and a FedRAMP PMO
and FIPS 199 lens. Each was prompted separately, saw the scenario narrative only, and saw neither the scalar
nor another lens's labels. The accountable scoring owner, Austen Summers, who works for the vendor of the
scored product, ruled every 2-2 split recorded here. Across the 135 distinct labeled findings, 112 were
unanimous, 15 split three to one and 8 split 2-2. No other division occurred.

## The first fit

Ninety golden findings ran through the real scoring code on the current path with the default
configuration, which gave each finding its true adjusted scalar. The panel labeled each finding's overall
impact severity. Fleiss kappa was 0.897. The normalizing maximum was then 16.0: CVSS 10, class +2.5, tier
+0.75, exploitability +1.75 and proximate +1.0. G90 reaches 16.0 exactly.

A sweep chose the offset-scaling rule. Each of seven candidate rules ran through the real scoring code and
was scored by its best possible threshold fit:

| Scaling rule | Ordinal loss | Exact | Leave-one-out | Under-calls |
|---|---|---|---|---|
| Flat | 11 | 79/90 | 84.4% | 1 (G48, deserialization and tamper, predicted narrow) |
| Linear, both signs | 11 | 79/90 | 78.9% | 0 |
| Square root, both signs | 11 | 79/90 | 84.4% | 0 |
| Power 1.5, both signs | 11 | 79/90 | 81.1% | 5 (injection, request-forgery and traversal predicted minimal) |
| Positive only, any of the three curves | 10 | 80/90 | 88.9% | 0 |

The positive-only curves tie exactly; linear was chosen as the simplest. Scaling both signs fails: it lifts
trivial findings on low-value assets as fast as it lowers inflated findings on high-value assets.

The thresholds were fit by minimizing ordinal loss, with ties broken by margin: 80 of 90 exact (88.9%), the
most any monotone thresholds reach on these labels; leave-one-out 88.9%; every residual a one-band
over-call. The first lock, and the four 2-2 splits:

| Word boundary | Normalized | Adjusted |
|---|---|---|
| Narrow | 0.1438 | 2.30 |
| Disruptive | 0.4047 | 6.47 |
| Debilitating | 0.6678 | 10.69 |

| ID | Finding | Split | Ruling | Reason |
|---|---|---|---|---|
| G11 | Config-file disclosure, ancillary segmented asset | minimal / narrow | minimal | Recon only, on a throwaway asset |
| G49 | Unauthenticated KEV remote code execution, ancillary segmented asset | narrow / disruptive | disruptive | Unauthenticated remote code execution is serious; the class offset already discounts the asset |
| G78 | Verbose stack trace on the identity and secrets service | minimal / narrow | minimal | A stack trace is a minimal effect |
| G82 | Authenticated cross-tenant federal record read, multi-tenant store | narrow / disruptive | disruptive | It breaks the core multi-tenant isolation guarantee on federal data |

The ten residuals: eight low-severity findings the panel calls minimal sit just above the narrow cut (G11,
G14, G19, G20, G36, G77, G78, G81), because the panel separates them from real narrows by finding type,
which no monotone function of base score and asset class can express. G57 (narrow rated disruptive) and G75
(disruptive rated debilitating) are boundary cases in the safe direction. None is relabeled.

## The exposure set

Twelve internet-exposed findings with no CVSS score (G91 to G102). Kappa 0.944, three findings in each word,
no 2-2 split. Before the change these findings scored near zero, and the best thresholds fit 3 of 12. Under
the fit rule the equation gained the exposure seed: 9.0 for critical or high, 5.0 for medium, 2.0 for low,
0 for informational or unknown. A substitute CVSS base mapped from severity was rejected. At the first lock
all 12 classified exactly, the negative controls G99, G100 and G101 stayed minimal, and no golden scalar moved.

## The non-host set

Twenty-two findings on container images, buckets, functions, security groups, databases, network devices
and web applications (G103 to G124). Kappa 0.837. One 2-2 split: G111, a server-side request forgery in a
function dependency behind a public function URL, ruled narrow, because a function has no instance-metadata
service to steal credentials from and the workload is non-federal. At the first lock: 14 exact, six
over-calls (G108, G111, G112, G116, G119, G120), and two unanimous under-calls that no thresholds could fix:

- G110, a wildcard execution role, medium severity, on an ancillary internal-routable asset, sat at -2.75
  against a unanimous narrow.
- G106, a bucket policy that grants public read of the multi-tenant federal record set, CVSS 7.5, sat at
  10.5625, 0.13 under the debilitating cut, against a unanimous debilitating.

Two changes followed. The misconfiguration seed (9.0, 6.0, 2.0, 0) applies to a declared misconfiguration
with no CVSS and no port. Its medium value is 6.0, not 5.0, because any medium seed at or below 5.05 leaves
G110 minimal; 6.0 puts it at 3.25, inside narrow with margin on both sides. The public-data-exposure term
(+0.5) lifts G106 to 11.0625, debilitating. Result: 16 exact, the same six over-calls, zero under-calls, and
the 102 fitted vectors unchanged. One shape was kept out: a no-CVSS, no-port misconfiguration on a federal
data store. A medium one on an internal-routable store with offset +2.0 computes 6.0 + 2.0 x 0.6 - 0.75 =
6.45, 0.02 under the disruptive cut, so no thresholds can separate its plausible labels.

## The quadrant and probe round

Four quadrant findings (G125 to G128) probe regions the golden set under-samples, and join the fit. Seven
probe findings (G129 to G135) test specific decisions and never join the fit. Kappa was 0.729 on the probe
set and 0.293 on the quadrant set, which has four items and two 2-2 splits.

| ID | Finding | Ruling | Reason |
|---|---|---|---|
| G125 | Export flaw returns other tenants' full report archives | debilitating | A full-store cross-tenant read of the most sensitive data is not held a word below G126 by an account barrier alone |
| G126 | Admin-console query returns other tenants' rows; anyone can sign up and self-grant the role | debilitating | Self-signup makes the high privilege free, so this is an unauthenticated cross-tenant read in practice |
| G131 | Passwordless trust authentication on the federal store, no listening port reported | disruptive | Severity follows demonstrated reachability; G130 stays above G131 |

G127 (disruptive) and G128 (narrow) matched their scores. G125 (normalized 0.519) and G126 (0.368) had
consensus debilitating under the 0.6678 cut, and G126 sat below G127 (0.472) in score but above it in label,
which no monotone thresholds can fit. G132 (a severe finding on a low-value segmented asset) was unanimous
narrow, the word its discounted score gives. G133 and G134, which differ only in an exposed or hidden version
banner, both came back disruptive. G135, the highest offset-built score with no exploit evidence, was
unanimous debilitating. G129 (a CVSS vector with no base score) and G130 (a declared misconfiguration that
reports a port) keep scalars from before two input fixes, both near zero; both were labeled debilitating.

## The refit that failed

A constrained search over the merged 94 findings looked for thresholds that meet a bar fixed in advance:
zero under-calls, at most 12 mismatches, ordinal loss at most 14, and leave-one-out no worse than training.
No such thresholds exist. The best constrained result, 0.1438, 0.3673 and 0.3673, merges the disruptive and
debilitating bands to catch G126: 36 misclassified against 12, ordinal loss 39 against 14, leave-one-out
59.6% against a training figure of 61.7%. The verdict was FIT BREAKS, and the thresholds did not move. The
cause is in CVSS: the vector cannot tell a same-tenant confidentiality breach from a cross-tenant one.

## The cross-tenant term and the current lock

Under the fit rule the equation gained a flat term that does not depend on the base score. It fires on a
declared cross-tenant data-access class plus a High confidentiality requirement on the winning
classification. A design that inferred the term from the CVSS confidentiality metric and an asset flag was
rejected, because that metric does not carry the cross-tenant distinction. The size T was swept with the
normalizing maximum set to 16.0 + T and graded against the same bar. The rule "take the smallest passing T"
was fixed before the sweep ran. Only G125 (adjusted 8.30 before the term) and G126 (5.88) carry the term.

| T | Maximum | Under-calls | Mismatches | Ordinal loss | Leave-one-out | Verdict |
|---|---|---|---|---|---|---|
| 1.00 to 3.75 | 17.00 to 19.75 | 0 | 33 falling to 13 | 34 falling to 13 | not reached | fail |
| 4.00 to 4.75 | 20.00 to 20.75 | 0 | 10 | 10 | 88.3%, below training 89.4% | fail |
| 5.00 | 21.00 | 0 | 10 | 10 | 89.4%, equal to training | pass, locked |
| 5.25 to 8.00 | 21.25 to 24.00 | 0 | 10 | 10 | 89.4% | pass |

The passing range is 5.00 to 8.00. Below it, a held-out quadrant finding is misclassified until T reaches
5.0. The current lock, over the merged 94 findings:

| Quantity | Locked value |
|---|---|
| Cross-tenant term | +5.0 |
| Normalizing maximum | 21.0 |
| Narrow cut | 0.1095 normalized (2.30 adjusted) |
| Disruptive cut | 0.3083 normalized (6.47 adjusted) |
| Debilitating cut | 0.4924 normalized (10.34 adjusted) |

The fit: 84 of 94 exact (89.4%), the most any monotone thresholds reach on these labels; ordinal loss 10;
zero under-calls; leave-one-out 89.4%, equal to training; Fleiss kappa 0.874; verdict FIT HOLDS. Each cut's
interval has width 0.0000 on this set. The ten residuals are the same ten over-calls as in the first fit.
Only the debilitating cut moved (10.69 to 10.34 adjusted). G125 now normalizes to 0.6333 (adjusted 13.30),
G126 to 0.5181 (10.88), G127 to 0.3595 (7.55) and G128 to 0.1876 (3.94): each predicts its consensus word.

All 124 earlier findings (golden 90, exposure 12, non-host 22) kept the same adjusted scalars. G125 and G126
rose by exactly 5.0, and raising the maximum to 21.0 clamped nothing. Exposure finding G96 became a one-band
over-call (disruptive rated debilitating) because the top cut dropped. A larger T in the passing range would
avoid it, but the smallest-passing rule stands, and the tests pin G96 so it cannot become an under-call.

## What the fit shows and what it does not

Fitted: the three cuts, the exposure seed and the misconfiguration seed, whose medium 6.0 alone was forced by
a label (its other values follow the exposure ladder). The same sweep chose the scaling rule. The
public-data-exposure term is asserted: a labeled set forced its existence, not its size. The cross-tenant
term is author-adjudicated (see Disclosures). Asserted: every offset size, the word-to-N mapping, the
breadth ceiling, the KEV floor level and its relaxation, the countermeasure credit cap (0.90) and the
unapproved-credit threshold (0.50). Justified: the LEV threshold and the prevalence buckets. The fit sets where the four
words fall on the adjusted scalar given the offset tables, and says nothing about the tables or the layers
above the word. The mapping gives no N0: the lowest rating is N1, so a fully mitigated finding rates one
band high.

The offset sizes are asserted by decision. The per-value rationale in each factor dossier is their whole
provenance record. Fitting about twenty free sizes needs a labeled set several times the golden set that
varies one class, tier or signal at a time; a small panel then invites overfitting; and no independent human
has checked the panel's labels. Three triggers reopen the decision: independent human validation finds
disagreement concentrated in one class, tier or signal; a panel round isolates one offset and separates it
beyond what its size explains; or ratings in use show systematic mis-ranking traced to one class or tier.

## Disclosures

1. The panel is model-assisted, and the owner ruled the splits. Kappa measures the consistency of four
   prompted perspectives of one model family, not human agreement. No independent human panel has validated
   the labels. This record is internally consistent, not externally validated.
2. Recorded about the panel: the lens names; separate prompts with the narrative only, blind to the scalar
   and to the other lenses; a sheet order set by a stable hash of the scenario identifier, so position
   carries no information about the score; every label, ruling and reason. Not recorded: each lens's prompt
   text beyond its name, the model and its version, the sampling settings and whether each item had a fresh
   context, and whether the owner could see the scalar while ruling. The labels and the fit re-derive from
   this repository, but no independent party can re-generate the labels: the panel is not a reproducible
   instrument.
3. The cross-tenant term has a small evidence base: G125 and G126, both 2-2 splits the owner ruled. On those
   rows the personas fell into two correlated groups, so the independent label sources number closer to two
   than four. Its status is author-adjudicated.
4. T = 5.0 and T = 4.0 tie on mismatches and ordinal loss. They differ only in leave-one-out, 84 of 94
   against 83 of 94: one finding, in a statistic that checks stability within the set, not generalization.
5. Three quantities were fit and no more: the cuts, the exposure seed and the misconfiguration seed.
6. No set was held out. Every labeled item shaped the model, so no figure here is an out-of-sample result.
   The probe set was never fitted, but it was written to test decisions, not held back.
7. The fit over-calls by design. The zero-under-call constraint pins each cut to the most severe label at
   that score, so every remaining error is an over-call. A fit centered on the labels would err both ways.
8. The fit used inputs set directly by the fit code. A separate audit checked the inputs that scan data
   supplies to the scoring code, and found five defects, all fixed: a CVSS vector with no base score fell to a base of zero; severity kept the
   first value recorded for a vulnerability, and a pushed finding with no severity became medium; any pushed
   reachability value counted as scanner-observed; a declared misconfiguration with a port fell through both
   seeds; and the EPSS top-band input reached only the fit code. A score computed before a fix reflects the
   defect until it is recalculated.
9. Countermeasure credit is the largest lever an operator holds. The credit applied is min(credit,
   max(0.50, validated credit)), capped at 0.90. Unapproved countermeasures can still earn up to 0.50 on a
   finding not on the KEV list, which can move it down a band and lengthen its deadline. The equation does
   not check that a countermeasure is deployed or covers its assets. No labeled set carries a
   countermeasure, so no fit tests 0.50 or 0.90.
10. Declared facts are not verified by the equation. The misconfiguration and cross-tenant gates read facts
    the scan source declares. An undeclared cross-tenant read scores as if the fact were absent: an accepted
    false negative, not a safe default.
