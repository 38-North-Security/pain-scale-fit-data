# PAIN Scale Fit Record

This record states how the three thresholds of the PAIN Scale were fitted, how the fit was tested with
adversarial findings and fitted again, and what the fit does and does not show. Section 7 of the white paper
The PAIN Scale summarizes this record, and Section 8 of the paper states the limitations. The data and the
fitting code in this repository recompute every fit figure in this record. The README describes how to run
the fit, and it maps the names used in the data files and the program output to the terms used in this
record.

## Terms

Table 1 defines the terms of this record.

Table 1. Terms used in this record.

| Term | Definition |
|---|---|
| Adjusted score | The value that the rating calculation produces before normalization. |
| Normalized score | The adjusted score divided by the normalizing maximum, limited to the interval 0 to 1. |
| Severity level | Minimal, Narrow, Disruptive or Debilitating. |
| Threshold | One of the three boundaries between severity levels on the normalized score. |
| Panel | Four prompted AI-model personas that label findings without access to the score, one set at a time. |
| Panel label | The strict majority of the four labels. A 2-2 split takes the ruling of the scoring owner. |
| Underestimate | A predicted severity level that is lower than the panel label. |
| Overestimate | A predicted severity level that is higher than the panel label. |
| Ordinal loss | The sum over all findings of the number of severity levels between the predicted level and the panel label. |
| Leave-one-out accuracy | The share of findings that classify exactly when each finding in turn is omitted and the thresholds are fitted to the remaining findings. |
| Fit rule | A labeled set that no thresholds can fit requires a change to the model, never a changed label or a wider tolerance. |
| Class | One of the classes that Section 2.4 of the white paper defines. This record calls the first class "fitted". |

## Panel

The four personas are a strict third-party assessor persona, a mission-owner persona, an offensive red-team
persona and a FedRAMP PMO and FIPS 199 persona. Each persona was prompted separately, read the scenario
narrative only, and saw neither the score nor the labels of another persona. The accountable scoring owner,
Austen Summers, who works for the vendor of the product whose thresholds were fitted, ruled every 2-2 split
recorded here. Across the 135 distinct labeled findings, 112 were unanimous, 15 were 3-1 splits and 8 were
2-2 splits. No other division occurred.

## Initial Fit

The scoring code of the product computed the adjusted score of each of the 90 findings of the main labeled
set. The panel labeled the overall impact severity of each finding. Fleiss kappa was 0.897. The normalizing
maximum at the initial fit was 16.0, the sum of five parts: 10 for the CVSS base score, +2.5 for
classification, +0.75 for the exposure tier, +1.75 for exploitability and threat, and +1.0 for proximate
vulnerabilities. G90 reaches 16.0 exactly.

A parameter sweep selected the offset-scaling rule. Each of seven candidate rules ran through the scoring
code and was scored by the best threshold fit that it could achieve (Table 2).

Table 2. Results of the parameter sweep over the seven candidate scaling rules, 90 findings.

| Scaling rule | Ordinal loss | Exact matches | Leave-one-out accuracy | Underestimates |
|---|---|---|---|---|
| No scaling | 11 | 79/90 | 84.4% | 1 (G48, deserialization and tamper, predicted Narrow) |
| Linear, both signs | 11 | 79/90 | 78.9% | 0 |
| Square root, both signs | 11 | 79/90 | 84.4% | 0 |
| Power 1.5, both signs | 11 | 79/90 | 81.1% | 5 (injection, request-forgery and traversal predicted Minimal) |
| Positive offsets only, any of the three curves | 10 | 80/90 | 88.9% | 0 |

The three positive-only rules tie exactly, and the linear curve was selected as the simplest. Scaling both
signs was rejected, because it also reduces the negative offset of a low-value asset and so raises trivial
findings.

The thresholds were fitted by minimizing ordinal loss. Among equal results, the fit takes the widest
margins. The initial fit classified 80 of 90 findings exactly (88.9%), which is the most that any monotone
thresholds reach on these labels. Leave-one-out accuracy was 88.9%, and every residual error was a one-level
overestimate. Table 3 gives the thresholds of the initial fit, and Table 4 gives its four 2-2 splits.

Table 3. Thresholds of the initial fit.

| Threshold | Normalized score | Adjusted-score units |
|---|---|---|
| Narrow | 0.1438 | 2.30 |
| Disruptive | 0.4047 | 6.47 |
| Debilitating | 0.6678 | 10.69 |

Table 4. The 2-2 splits of the initial fit, and the ruling on each.

| ID | Finding | Split | Ruling | Reason |
|---|---|---|---|---|
| G11 | Config-file disclosure, ancillary segmented asset | Minimal / Narrow | Minimal | Reconnaissance only, on an asset of no value |
| G49 | Unauthenticated KEV remote code execution, ancillary segmented asset | Narrow / Disruptive | Disruptive | Unauthenticated remote code execution is serious, and the classification offset already lowers the score for the asset |
| G78 | Verbose stack trace on the identity and secrets service | Minimal / Narrow | Minimal | A stack trace is a minimal effect |
| G82 | Authenticated cross-tenant federal record read, multi-tenant store | Narrow / Disruptive | Disruptive | It breaks the multi-tenant isolation guarantee on federal data |

Of the ten residual errors, eight are low-severity findings with a Minimal panel label that score just
above the Narrow threshold (G11, G14, G19, G20, G36, G77, G78, G81). The panel separates them from Narrow
findings by finding type, which no monotone function of the base score and the asset classification can
capture. G57 (Narrow predicted Disruptive) and G75 (Disruptive predicted Debilitating) are borderline cases
and are overestimates. No label was changed.

## Exposure Set

The exposure set holds twelve findings with no CVSS score (G91 to G102). Eleven are internet-exposed, and
G101 is on an internal-routable asset. Fleiss kappa was
0.944, with three findings at each severity level and no 2-2 split. Without a substitute base score these
findings scored near zero, and the best thresholds fit 3 of 12. Under the fit rule the model gained the
exposure substitute base score: 9.0 for a reported severity of critical or high, 5.0 for medium, 2.0 for
low, and 0 for informational or unknown. A CVSS base score mapped from the reported severity was rejected.
At the thresholds of the initial fit all 12 classified exactly, the negative controls G99, G100 and G101
were Minimal, and no adjusted score in the main labeled set changed. The model no longer uses the
exposure substitute base score. The section Assumed Vectors in Place of the Substitute Base Scores
states the rule that replaced it and how the set classifies under that rule.

## Non-Host Set

The non-host set holds twenty-two findings on container images, buckets, functions, security groups,
databases, network devices and web applications (G103 to G124). Fleiss kappa was 0.837. The set has one 2-2
split, G111, a server-side request forgery in a function dependency behind a public function URL. The
scoring owner ruled it Narrow, because a function has no instance-metadata service to take credentials from
and the workload is non-federal. At the thresholds of the initial fit the set had 14 exact matches, six
overestimates (G108, G111, G112, G116, G119, G120), and two underestimates against unanimous labels that no
thresholds could correct:

- G110, a wildcard execution role, medium severity, on an ancillary internal-routable asset, had an adjusted
  score of -2.75 against a unanimous Narrow.
- G106, a bucket policy that grants public read of the multi-tenant federal record set, CVSS 7.5, had an
  adjusted score of 10.5625, 0.13 below the Debilitating threshold, against a unanimous Debilitating.

Two changes followed. The misconfiguration substitute base score (9.0, 6.0, 2.0, 0) applied to a declared
misconfiguration with no CVSS score and no CVSS vector, when the exposure substitute base score did not
apply. Its medium value was 6.0, not 5.0, because any medium value
at or below 5.05 left G110 Minimal, and 6.0 put it at 3.25, inside Narrow with margin on both sides. The
public-data-exposure term (+0.5) raises G106 to 11.0625, Debilitating. The result was 16 exact matches, the
same six overestimates, no underestimate, and no change to the 102 findings fitted before. One kind of
finding was kept out of the set: a misconfiguration with no CVSS score and no port on a federal data store.
A medium one on an internal-routable store with offset +2.0 computed 6.0 + 2.0 x 0.6 - 0.75 = 6.45, 0.02
below the Disruptive threshold, so no thresholds could separate its plausible labels. The model no longer
uses the misconfiguration substitute base score. The public-data-exposure term remains.

## Adversarial Set and Probe Set

The four findings of the adversarial set (G125 to G128) probe regions that the main labeled set
under-samples, and they are included in the fit. The seven findings of the probe set (G129 to G135) test
specific design decisions and are never included in a fit. Fleiss kappa was 0.729 on the probe set and 0.293
on the adversarial set, which has four findings and two 2-2 splits. Table 5 gives the ruling on each 2-2
split of the two sets.

Table 5. The 2-2 splits of the adversarial set and the probe set, and the ruling on each.

| ID | Finding | Ruling | Reason |
|---|---|---|---|
| G125 | Export flaw returns the full report archives of other tenants | Debilitating | A full cross-tenant read of the most sensitive data is not placed a level below G126 because it needs an account |
| G126 | Admin-console query returns the rows of other tenants, and any person can register and assign the role to themselves | Debilitating | Self-registration removes the cost of the high privilege, so this is an unauthenticated cross-tenant read in practice |
| G131 | Passwordless trust authentication on the federal store, no listening port reported | Disruptive | Severity follows demonstrated reachability, and G130 stays above G131 |

G127 (Disruptive) and G128 (Narrow) matched their scores. G125 (normalized score 0.519) and G126 (0.368)
had the panel label Debilitating against the Debilitating threshold of 0.6678. G126 was below G127 (0.472)
in score and above it in label, which no monotone thresholds can fit. G132 (a severe finding on a low-value
segmented asset) was unanimous Narrow, the severity level that its score gives. G133 and G134, which differ
only in an exposed or hidden version banner, both had the panel label Disruptive. G135, the highest score
that the offsets produce with no exploitation evidence, was unanimous Debilitating. G129 (a CVSS vector
with no base score) and G130 (a declared misconfiguration that reports a port) were both labeled
Debilitating, unanimously.

G129 takes its base score from its vector, has an adjusted score of 13.985 and classifies Debilitating, its
panel label. G130 and G131 carry no CVSS score and take the assumed vector of a critical severity, base
score 9.1. Each has an adjusted score of 11.17 and classifies Debilitating. G130 classifies at its panel
label. G131, panel label Disruptive, is a one-level overestimate. The ruling on G131 placed it below G130
because severity follows demonstrated reachability, and the two findings, which differ only in a reported
port, have the same score. Under the misconfiguration substitute base score both had the adjusted score
10.05 and classified Disruptive, an underestimate of G130 by one severity level. The other five probe
findings classify at their panel labels.

## Constrained Fit Without a Cross-Tenant Term

A constrained search over the merged 94 findings looked for thresholds that meet acceptance bars fixed in
advance: no underestimate, at most 12 misclassified findings, ordinal loss at most 14, and leave-one-out
accuracy not below training accuracy. The values 12 and 14 are 2 findings and 4 levels above the result of
the initial fit. The author chose them, and no derivation of them was recorded. No such thresholds exist. The best constrained result is the
thresholds 0.1438, 0.3673 and 0.3673, which make the Disruptive and Debilitating thresholds equal in order
to classify G126. Table 6 compares this result with the acceptance bars. The program prints this verdict as
FIT BREAKS, and the thresholds were not changed. The cause is a property of CVSS: the vector cannot
distinguish a confidentiality breach within one tenant from a cross-tenant one.

Table 6. The best constrained result without a cross-tenant term, against the acceptance bars.

| Measure | Thresholds 0.1438, 0.3673 and 0.3673 | Acceptance bar |
|---|---|---|
| Misclassified findings | 36 | 12 |
| Ordinal loss | 39 | 14 |
| Leave-one-out accuracy | 59.6% | Training accuracy, 61.7% |

## Cross-Tenant Data-Access Term and Final Thresholds

Under the fit rule the model gained a flat term that does not depend on the base score. It applies when
the scan source declares a demonstrated cross-tenant data read and the winning classification carries a
High confidentiality requirement. A design that inferred the term from the CVSS confidentiality metric and
an asset attribute was rejected, because that metric does not carry the cross-tenant distinction. The size
T was selected by a parameter sweep with the normalizing maximum set to 16.0 + T, graded against the same
bars (Table 7). The rule to take the smallest passing T was fixed before the sweep ran. Only G125 (adjusted
score 8.30 before the term) and G126 (5.88) carry the term.

Table 7. Parameter sweep over the size T of the cross-tenant data-access term.

| T | Normalizing maximum | Underestimates | Misclassified | Ordinal loss | Leave-one-out accuracy | Result |
|---|---|---|---|---|---|---|
| 1.00 to 3.75 | 17.00 to 19.75 | 0 | 33 decreasing to 13 | 34 decreasing to 13 | not reached | fails |
| 4.00 to 4.75 | 20.00 to 20.75 | 0 | 10 | 10 | 88.3%, below training 89.4% | fails |
| 5.00 | 21.00 | 0 | 10 | 10 | 89.4%, equal to training | passes, selected |
| 5.25 to 8.00 | 21.25 to 24.00 | 0 | 10 | 10 | 89.4% | passes |

The passing range is 5.00 to 8.00. Below it, one omitted adversarial finding is misclassified in
leave-one-out until T reaches 5.0. Table 8 gives the final values, over the merged 94 findings.

Table 8. Final values of the fit over the merged 94 findings.

| Quantity | Value |
|---|---|
| Cross-tenant data-access term | +5.0 |
| Normalizing maximum | 21.0 |
| Narrow threshold | 0.1095 normalized (2.30 adjusted-score units) |
| Disruptive threshold | 0.3083 normalized (6.47 adjusted-score units) |
| Debilitating threshold | 0.4924 normalized (10.34 adjusted-score units) |

The final fit classifies 84 of 94 findings exactly (89.4%), which is the most that any monotone thresholds
reach on these labels. Ordinal loss is 10, no finding is underestimated, leave-one-out accuracy is 89.4%,
equal to training accuracy, and Fleiss kappa is 0.874. The program prints the verdict FIT HOLDS. The
interval of each threshold has width 0.0000 on this set. The ten residual errors are the same ten
overestimates as in the initial fit. In adjusted-score units only the Debilitating threshold moved (10.69 to
10.34). At the final thresholds, G125 has the normalized score 0.6333 (adjusted score 13.30), G126 0.5181
(10.88), G127 0.3595 (7.55) and G128 0.1876 (3.94), and each classifies at its panel label.

All 124 earlier findings (main labeled set 90, exposure 12, non-host 22) kept the same adjusted scores. G125
and G126 rose by exactly 5.0, and raising the maximum to 21.0 reduced no adjusted score through the limit.
Exposure finding G96 became a one-level overestimate (Disruptive predicted Debilitating) because the
Debilitating threshold was lowered. A larger T in the passing range would avoid it, but the smallest-passing
rule was kept. The tests assert the result for G96, so it cannot become an underestimate without a failed
test. Under the assumed vectors G96 classifies at its panel label.

## Baseline: Base Score Alone

A baseline fits three thresholds to the CVSS base score alone, with the same fitting code and the same
panel labels. Table 9 gives the result. On the 94 findings, the offsets and the declared-fact terms account
for 13 further exact matches and for the removal of every underestimate.

Table 9. Thresholds fitted to the base score alone.

| Fit | First 90 findings | All 94 findings |
|---|---|---|
| Without the zero-underestimate rule | 71 of 90 exact (78.9%) | 71 of 94 exact (75.5%), ordinal loss 24, 8 underestimates, leave-one-out accuracy 69.1% |
| Under the zero-underestimate rule | 58 of 90 exact (64.4%) | 25 of 94 exact (26.6%) |

The baseline is recomputed by replacing the adjusted score of each finding of the main labeled set with its
base score, replacing the normalized score with the base score divided by 21.0, and running the fit. The
tests do not assert the baseline figures.

## Assumed Vectors in Place of the Substitute Base Scores

The scoring owner later ruled that a finding with no CVSS score and no CVSS vector takes an assumed
vector, and that the two substitute base scores no longer set a base. An assumed vector is a CVSS v3.1
vector with the worst-case exploitability metrics (attack vector network, no privileges required, no user
interaction, scope unchanged) and availability impact none. The reported severity sets the other metrics
(Table 10). A finding whose reported severity is informational takes the vector of a low severity when the
scanner reported that value. A finding whose severity is informational because the scanner has not rated
it or because the parser set a default, and a finding whose reported severity is empty or unknown, takes
the vector of a high severity. An assumed vector carries no privileges required and no user interaction, so the finding
also takes the two privilege offsets of +0.5 each, which a substitute base score did not receive. The
fitting code gives a labeled finding with no CVSS score its assumed vector by the same rule that the
product applies.

Table 10. The assumed vectors.

| Reported severity | Attack complexity | Confidentiality | Integrity | Base score |
|---|---|---|---|---|
| Critical | Low | High | High | 9.1 |
| High, informational that no scanner reported, empty or unknown | Low | High | None | 7.5 |
| Medium | Low | Low | None | 5.3 |
| Low, and informational that the scanner reported | High | Low | None | 3.7 |

The thresholds were not fitted again. Every finding of the main labeled set carries a CVSS score, so no
adjusted score of the 94 findings changed, and the fit of Table 8 is unchanged: 84 exact matches, ordinal
loss 10, no underestimate, leave-one-out accuracy 89.4% and Fleiss kappa 0.874. Nineteen labeled findings
carry no CVSS score: the twelve findings of the exposure set, five of the non-host set (G107, G110, G112,
G113 and G114) and two of the probe set (G130 and G131). Three of them carry an informational severity
that the scanner reported: G99 and G113, intended public HTTPS listeners, and G107, a hygiene finding for
encryption at rest. Each takes the vector of a low severity. Table 11 gives the classification of the
three sets at the final thresholds with the substitute base scores, and with the assumed vectors before
and after that rule for a reported informational severity.

Table 11. Classification at the final thresholds with the substitute base scores and with the assumed
vectors. The column "assumed vector" gives the rule in force, and the column "high vector for every
informational severity" gives the rule before it.

| Set | Misclassified, substitute | Misclassified, high vector for every informational severity | Misclassified, assumed vector | Ordinal loss, substitute | Ordinal loss, high vector for every informational severity | Ordinal loss, assumed vector | Underestimates, assumed vector |
|---|---|---|---|---|---|---|---|
| Exposure, 12 findings | 1 (G96) | 4 (G92, G99 by two levels, G100, G101) | 4 (G92, G99, G100, G101) | 1 | 5 | 4 | 0 |
| Non-host, 22 findings | 6 | 8 (the six, G107, and G113 by two levels) | 7 (the six and G113) | 6 | 9 | 7 | 0 |
| Probe, 7 findings | 1 (G130, an underestimate) | 1 (G131) | 1 (G131) | 1 | 1 | 1 | 0 |

Every residual error under the assumed vectors is a one-level overestimate. G96 and G130 classify at
their panel labels. G99 and G113 have the panel label Minimal. Under the high vector each had the adjusted
score 9.0625, the same as G91 and G97, whose panel label is Disruptive, and no monotone thresholds can
separate equal scores with different labels. Under the low vector each has the adjusted score 4.9775
(normalized 0.2370) and classifies Narrow. No other labeled finding has that score. G102, panel label
Narrow, has the lower score 4.6975, so no monotone thresholds classify G99 and G113 Minimal without an
underestimate. G107 has the adjusted score 1.95 (normalized 0.0929) and classifies Minimal, its panel
label. G92, G100 and G101 are one-level overestimates. G130 and G131 both have the adjusted score 11.17
under the assumed vector, so the statement of Table 5 that G130 stays above G131 does not hold under the
assumed vector.

The public-data-exposure term does not read the base score, so it applies on top of an assumed vector as
it does on top of a CVSS score from a scan. Among the labeled findings it applies only to G106. Without the
term, G106 has the adjusted score 10.5625, normalized 0.5030, which is above the Debilitating threshold of
the final fit, so the term changes no labeled severity level at the final thresholds.

## Scope of the Fit

The three thresholds are fitted. The exposure substitute base score and the misconfiguration substitute
base score were also fitted, and the model no longer uses them. The assumed vectors are asserted: the
scoring owner ruled their shape, and no labeled set determined them. The parameter sweep of the
initial fit selected the scaling rule. The public-data-exposure term is asserted, because a labeled set
required the term to exist but did not determine its size. The cross-tenant data-access term is
author-adjudicated (Limitations, item 3). The rating table is transcribed from the rule
VER-EVA-EPA. Five constants or groups of constants are asserted: every offset
size, the agency-count ceiling, the KEV minimum rating and its relaxation, the maximum
countermeasure credit (0.90) and the unapproved-credit limit (0.50). The LEV cutoff and the prevalence
bucket boundaries are justified. The fit sets where the four severity levels fall on the adjusted score
given the offset tables. It establishes nothing about the tables or about any step after the severity
level. The calculation does not produce N0. The lowest rating is N1, so a fully mitigated finding is rated
one level high.

The offset sizes are asserted by decision. The rationale for each value, stated in the factor dossiers, is
the whole record of the sizes. Fitting about twenty free sizes needs a labeled set several times the size of
the main labeled set that varies one classification, exposure tier or offset condition at a time. A fit of
that many sizes to the labels of a small panel risks overfitting, and no independent human has checked the
panel labels. The decision is reopened when any of the following occurs:

1. Independent human validation finds disagreement concentrated in one classification, tier or condition.
2. A panel round isolates one offset and separates it beyond what its size explains.
3. Ratings in use show systematic mis-ranking traced to one classification or tier.

## Limitations

1. The labels are not human judgments, and the scoring owner ruled the splits. Fleiss kappa measures the
   consistency of four prompted perspectives of one model family, not human agreement. No independent human
   panel has validated the labels. The fit is internally consistent, not externally validated.
2. The record of the labeling is incomplete. Four facts about the panel were recorded: the persona names,
   the use of separate prompts with the narrative only (without the score and without the labels of the
   other personas), a sheet order set by a stable hash of the scenario identifier, so that position carries
   no information about the score, and every label, ruling and reason. Five facts were not recorded: the
   prompt text of each persona beyond its name, the model and its version, the sampling settings, whether
   each item had a fresh context, and whether the owner could see the score while ruling. The labels and
   the fit recompute from this repository, but no independent party can generate the labels again.
3. The cross-tenant data-access term rests on two labels, G125 and G126, both 2-2 splits that the owner
   ruled. On both, the personas divided into two correlated groups, so the independent label sources number
   closer to two than four. Its class is author-adjudicated.
4. T = 5.0 and T = 4.0 tie on misclassified findings and ordinal loss. They differ only in leave-one-out
   accuracy, 84 of 94 against 83 of 94. The difference is one finding, in a statistic that checks stability
   within the set, not generalization.
5. Three cross-tenant findings were not declared. G46 and G82, in the main labeled set, and G115, in the
   non-host set, are cross-tenant reads that were not given the declared cross-tenant class when the term
   was added. The panel label of each is Disruptive: G82 by a 2-2 split that the owner ruled, and G46 and
   G115 unanimously. With the class declared, the adjusted score of G82 rises from 7.55 to 12.55, and the
   adjusted scores of G46 and G115 rise from 6.80 to 11.80. The model then rates each of the three
   Debilitating, a one-level overestimate. The fit was not rerun with those inputs.
6. The thresholds are the only fitted quantity that the model uses. The two substitute base scores were
   also fitted, and the assumed vectors replaced them.
7. No set was held out. Every labeled finding informed the model, so no figure here is an out-of-sample
   result. The probe set was never fitted, but it was written to test decisions, not held out.
8. Every residual error is an overestimate. The no-underestimate condition places each threshold at the
   most severe panel label at that score. A fit centered on the labels would have errors in both
   directions.
9. The labeled findings use test inputs set by the fitting code. The fit therefore does not show that the
   inputs that the product derives from real scan data match the inputs that the model specifies.
10. Countermeasure credit is not tested by the fit. The applied credit is min(credit, max(0.50, validated
    credit)), and the credit is capped at 0.90. Credit from countermeasures that no person has approved can
    reach 0.50, which can lower a finding by up to two severity levels and lengthen its deadline. On a
    finding listed in KEV, that credit does not lower the rating below the minimum rating, and the deadline
    is no later than the CISA due date when the entry carries one. The equation does not verify that a
    countermeasure is deployed or covers the asset. No labeled finding has a countermeasure, so no fit
    tests 0.50 or 0.90.
11. Declared facts are not verified by the equation. The two declared-fact terms read facts that the
    scan source declares. An undeclared cross-tenant read is scored
    as if the fact were absent, which underestimates it.
12. The labeled findings are scenarios that the author wrote. They are not a sample of findings observed
    in scans, so the fit figures do not estimate accuracy on a population of real findings.
13. Two labeled findings with no CVSS score classify one level above their panel label. G99 and G113,
    with the panel label Minimal and a reported informational severity, classify Narrow at a score above
    a finding with the panel label Narrow. The exposure, non-host and probe sets are outside the fit, so
    their residual errors did not move the thresholds.
14. The acceptance bars of the constrained fit, 12 misclassified findings and ordinal loss 14, are values
    that the author chose, with no recorded derivation.
