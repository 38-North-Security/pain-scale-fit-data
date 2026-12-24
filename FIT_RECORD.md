# PAIN Scale Fit Record

This record states how the three thresholds of the PAIN Scale were fitted, how the fit was tested with
adversarial findings and fitted again, and what the fit does and does not show. Section 7 of the white paper
The PAIN Scale summarizes this record, and Section 8 of the paper states the limitations. The data and the
fitting code in this repository recompute every fit figure in this record. The README describes how to run
the fit, and it maps the names used in the data files and the program output to the terms used in this
record. The last eight sections state the impact-only base test, the results of the studies of the
validation plan that have run, each beside the acceptance criteria that the plan set for it, the fit of
the changed model that the plan states, a backtest of the exploitability test on public data, a
residual study of the fit to the panel labels of arm 3 of Study 5, bootstrap intervals of the
thresholds, and Part A of Study 4.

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
the scan source declares a demonstrated cross-tenant data read and the applied classification carries a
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
VER-EVA-EPA. Three constants or groups of constants are asserted: every offset
size, the maximum countermeasure credit (0.90) and the unapproved-credit limit (0.50). The frozen model
also applied two asserted rules after the severity level, the agency-count ceiling and the KEV minimum
rating with its relaxation. Version 2.0 of the model applies neither, for the reasons that the section
Changed Model states. The LEV cutoff and the prevalence
bucket boundaries are justified. The fit sets where the four severity levels fall on the adjusted score
given the offset tables. It establishes nothing about the tables or about any step after the severity
level. The calculation does not produce N0. The lowest rating is N1, so a fully mitigated finding is rated
one level high.

The offset sizes are asserted by decision. The rationale for each value, stated in the factor dossiers, is
the whole record of the sizes. Fitting about twenty free sizes needs a labeled set several times the size of
the main labeled set that varies one classification, exposure tier or offset condition at a time. A fit of
that many sizes to the labels of a small panel risks overfitting, and no independent human has checked the
panel labels.

After version 2.0 of the model, an offset changes only in a tuning release, after a study with an
independent reference has a result (Section 2.6 of the paper). For the rating, the independent reference
is the labels of the second round of Study 3 of the validation plan, whose assessors are outside 38North
Security. Disagreement in that round that is concentrated in one classification, exposure tier or signal
leads to a fit of that offset, under the section Offset Fits After Study 4 of the plan. The following two
events are measurements. Each is reported, and neither changes an offset, because neither has an
independent reference:

1. A panel round varies a single offset alone, and the panel labels differ by more than the current size of
   the offset explains.
2. Ratings in use show systematic mis-ranking traced to one classification or tier.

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
3. The cross-tenant data-access term depends on two labels, G125 and G126, both 2-2 splits that the owner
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
    finding listed in KEV, the credit can lower the rating as far as N1, and the deadline is not later
    than the CISA due date when the entry has one. The equation does not verify that a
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

## Impact-Only Base Test

The model reads reachability and exploitability as inputs to the rating. A second reading holds that the
rating is the potential agency impact if the vulnerability is exploited, as the section Study 5 of the
validation plan states. The author changed the base and the offsets of the model on the 94 findings of
the main labeled set, with the published panel labels. The test replaces the base score with the CVSS v3.1
Impact sub score, removes four exploitability and threat offsets, or does both, and fits the thresholds
again. The four offsets are the Privileges Required, User Interaction, EPSS and ransomware campaign
offsets, and the Privileges Required and User Interaction offsets include the offset for both required.
No row applies the KEV minimum rating of the frozen model, and the fit of Table 8 applies none. A row
that adds terms keeps every other term of the model, the exposure-tier offset among them, and a positive
classification or exposure-tier offset is multiplied by the base of the row divided by 10, as in the
model. Table 12 gives the result. The command `go run . impact-base` computes the eight rows from the
files under `data/`, and the tests assert every figure of the table. The tests also recompute the
adjusted score of each of the 94 findings from its inputs and hold it equal to the recorded adjusted
score.

Table 12. Threshold fits on the 94 findings of the main labeled set with another base or with fewer
offsets.

| Score | Exact matches, zero-underestimate condition | Ordinal loss | Leave-one-out accuracy | Exact matches, underestimates permitted | Underestimates | Ordinal loss |
|---|---|---|---|---|---|---|
| The model | 84 | 10 | 89.4% | 84 | 0 | 10 |
| CVSS base score alone | 25 | 104 | 24.5% | 71 | 8 | 24 |
| Impact sub score alone, multiplied by 10 / 6.1 | 22 | 96 | 22.3% | 59 | 27 | 38 |
| Impact sub score as the base, multiplied by 10 / 6.1, every offset kept | 53 | 41 | 53.2% | 81 | 6 | 13 |
| Impact sub score as the base, every offset kept | 67 | 27 | 68.1% | 81 | 5 | 13 |
| Impact sub score as the base, multiplied by 10 / 6.1, four offsets removed | 47 | 48 | 46.8% | 73 | 5 | 21 |
| Impact sub score as the base, four offsets removed | 51 | 44 | 52.1% | 76 | 8 | 18 |
| CVSS base score as the base, four offsets removed | 84 | 10 | 88.3% | 86 | 1 | 8 |

The multiplication by 10 / 6.1 gives the Impact sub score a largest value of about 10. The first two rows
equal the figures of Table 8 and Table 9. Under the zero-underestimate condition, the four rows with the
Impact sub score as the base classify between 47 and 67 of the 94 findings exactly, against 84 for the
model. With the four offsets removed and the base score kept, the thresholds of the zero-underestimate fit
are 0.0798, 0.2704 and 0.4671. That fit classifies the same 84 findings exactly and overestimates the same
ten as the model: G11, G14, G19, G20, G36, G57, G75, G77, G78 and G81. Its leave-one-out accuracy is
88.3%, against 89.4% for the model. The main labeled set was not written to vary these inputs one at a
time, so it does not show that the four offsets are needed, and it does not show that they are not.

The test does not separate the two readings. The labeling sheet of each labeled set showed the labeler the
CVSS base score, the exposure tier and the exploitability signals of each finding, and stated that all of
them count. A score without those inputs therefore fits the published panel labels worse for that reason
alone. Study 5 of the validation plan recorded new panel labels under the second reading, and the next
section states its result. The test has five further limits.

1. The classification and exposure-tier offsets and the rule that multiplies a positive offset by the base
   divided by 10 were designed with the CVSS base score as the base. The comparison therefore favors the
   model.
2. The labels are the published panel labels of four prompted AI-model personas.
3. The test changes the base inside this model. It does not test another method of rating.
4. The main labeled set was not written to vary the Privileges Required, User Interaction and EPSS inputs
   one at a time.
5. Every row that adds terms keeps the exposure-tier offset, which the second reading excludes as a
   reachability input. No row that adds terms is therefore a score under the second reading. The row of
   the Impact sub score alone is one, and it equals score F of Study 5. Scores C and D of Study 5 are
   such scores too. Score B leaves out the exposure-tier offset and keeps the CVSS base score, which
   holds exploitability metrics.

## Study 5. Impact If Exploited

Study 5 of the validation plan measures whether a score that excludes reachability and exploitability
classifies labels that were recorded under the same exclusion. The plan fixed the instruction, the persona
prompts, the scores and the criteria of the study before any label of the study existed. The section
Departures From the Plan in Study 5 states where the run departed from the plan. The command
`go run . study5` computes the agreement, label and fit figures of this section and of the section
Study 2. First Panel from the files under `data/`. Table 13 is read from
`data/study5_configuration.json`. The times and record counts of Table 25 are read from the `at` field of
`data/study5_replies.jsonl`, and the figures on the 83 discarded records from
`data/study5_replies_discarded.jsonl`. The study changes no constant of the model.

### Panel and Recorded Configuration

A panel of the four personas of the published labels labeled all 135 findings of the five labeled sets on
11 December 2026, from 16:34:42 to 19:18:01 UTC. The four persona prompts were written for this study, and
they are not the prompts of the published labels, which were not recorded. A panel label in this study is
the severity level that three or four personas chose. A finding on which no level had three votes has no
panel label, and the scoring owner resolved none. Table 13 gives the configuration that
`data/study5_configuration.json` records under rule 5 of the plan. That file and the section Persona
Prompts of the plan hold the complete prompt text of each persona in each arm.

Table 13. Recorded configuration of the Study 5 panel.

| Item | Recorded value |
|---|---|
| Developer | Anthropic |
| Model | `anthropic.claude-opus-5-5` |
| Version | `claude-opus-5-5` |
| Sampling | No temperature, top-p or top-k value was sent, so the default sampling of the model applied. No thinking parameter and no effort parameter was sent, so the default thinking mode and the default effort of the model applied. The maximum output was 16000 tokens. No fallback model was set. Each request was sent through the Messages interface of Amazon Bedrock with version 2.19.0 of the Anthropic SDK for Python. |
| Fresh context | Each finding was labeled in a fresh context |
| What the personas could see | Each request held one system prompt and one user message, which is the entry of one finding in its arm. The entry of arm 1 is the row of the published sheet of the labeled set, which shows the CVSS base score, the exposure tier and the exploitability signals of the finding. The entries of arms 2, 3 and 4 have no field for them. No request held another finding, an earlier reply, an adjusted score or a label. |
| Records in the journal | 6,489, of which 10 hold no level |
| Input and output tokens | 3,755,637 and 2,026,334 |
| Arms that stopped with no labels | None |

### Arms

The panel labeled the findings in four arms, which Table 3 of the plan defines. Arm 1 uses the published
instruction, the published level definitions and the published sheet. Arm 2 changes the instruction to the
impact-if-exploited reading and the entry to the sheet of this study. Arm 3 changes the level definitions
to the four customer effect definitions of FedRAMP. Arm 4 removes the 27 listed terms from each entry by
the fixed rule of the plan. Each persona labeled each finding three times in each arm, in three separate
requests, and its label is the median level of its replies. The whole run is 6,480 requests. The labels
of arm 3 are the panel labels of the study. Table 14 gives the agreement in each arm and the change in
panel labels from each arm to the next, over the findings that have a panel label in both arms. A label
rose when the label of the later arm is higher. Table 15 gives the three tables of labels.

Table 14. Arms of the Study 5 panel, their agreement, and the change in panel labels from the arm before.

| Arm | Instruction | Level definitions | Entry of a finding | Fleiss kappa | Findings with no panel label | Rose | Fell | Stayed | Findings compared |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Published | Published | The published sheet | 0.821 | 13 | Not applicable | Not applicable | Not applicable | Not applicable |
| 2 | Impact if exploited | Published | The sheet of the study | 0.710 | 15 | 18 | 18 | 72 | 108 |
| 3 | Impact if exploited | FedRAMP | The sheet of the study | 0.760 | 14 | 16 | 9 | 81 | 106 |
| 4 | Impact if exploited | FedRAMP | The sheet of the study, with the listed terms removed | 0.759 | 16 | 1 | 1 | 112 | 114 |

Table 15. Panel labels of each arm against the panel labels of the next arm. Each row is the label of the
earlier arm, and each column is the label of the later arm.

| Arms | Earlier label | Minimal | Narrow | Disruptive | Debilitating |
|---|---|---|---|---|---|
| 1 and 2 | Minimal | 16 | 1 | 0 | 0 |
| 1 and 2 | Narrow | 15 | 18 | 9 | 0 |
| 1 and 2 | Disruptive | 0 | 2 | 18 | 8 |
| 1 and 2 | Debilitating | 0 | 1 | 0 | 20 |
| 2 and 3 | Minimal | 34 | 1 | 0 | 0 |
| 2 and 3 | Narrow | 7 | 6 | 3 | 0 |
| 2 and 3 | Disruptive | 1 | 1 | 9 | 12 |
| 2 and 3 | Debilitating | 0 | 0 | 0 | 32 |
| 3 and 4 | Minimal | 44 | 1 | 0 | 0 |
| 3 and 4 | Narrow | 1 | 6 | 0 | 0 |
| 3 and 4 | Disruptive | 0 | 0 | 14 | 0 |
| 3 and 4 | Debilitating | 0 | 0 | 0 | 48 |

### Panel Labels of Arm 3

Of the 135 findings, 121 have a panel label in arm 3. Fleiss kappa is 0.760, and 10 findings are 2-2
splits. The 14 findings with no panel label are left out of every fit figure. Ten are 2-2 splits: G25,
G33, G40, G43, G44, G49, G78, G85, G103 and G126. Three have votes spread over three levels: G57, G65 and
G79. One, G110, has votes spread over all four levels. Against the published panel label, 38 labels rose,
28 fell and 55 stayed. Twenty-three findings with the published label Disruptive have the label
Debilitating, and 25 findings with the published label Narrow have the label Minimal.

On the 94 findings of the main labeled set, 82 have a panel label. Fleiss kappa is 0.726, 9 findings are
2-2 splits, and the 12 findings with no panel label are G25, G33, G40, G43, G44, G49, G57, G65, G78, G79,
G85 and G126. Against the published panel label, 30 labels rose, 19 fell and 33 stayed. Table 16 gives
both tables.

Table 16. Panel labels of arm 3 against the published panel labels. Each row is the label of arm 3, and
each column is the published label.

| Findings | Label of arm 3 | Minimal | Narrow | Disruptive | Debilitating |
|---|---|---|---|---|---|
| All 121 labeled | Minimal | 20 | 25 | 2 | 0 |
| All 121 labeled | Narrow | 4 | 3 | 1 | 0 |
| All 121 labeled | Disruptive | 2 | 5 | 8 | 0 |
| All 121 labeled | Debilitating | 0 | 4 | 23 | 24 |
| Main labeled set, 82 labeled | Minimal | 12 | 17 | 2 | 0 |
| Main labeled set, 82 labeled | Narrow | 4 | 3 | 0 | 0 |
| Main labeled set, 82 labeled | Disruptive | 1 | 5 | 4 | 0 |
| Main labeled set, 82 labeled | Debilitating | 0 | 3 | 17 | 14 |

### Fits of the Scores

Table 4 of the plan defines the scores. Score A is the adjusted score of the model. Score B is the CVSS
base score with the classification offset, the proximate-vulnerability offsets and the cross-tenant
data-access term, and without the exposure-tier, privilege, EPSS and ransomware campaign offsets. Scores C
and D replace the base of score B with the CVSS v3.1 Impact sub score, with and without multiplication by
10 / 6.1. Scores C-R and D-R add the requirement limit, under which a finding on an asset with no High
requirement does not classify above Disruptive. Scores E and F are the CVSS base score and the multiplied
Impact sub score with no term added. The fitting code fitted three thresholds for each score to the labels
of arm 3, under the zero-underestimate condition and with underestimates permitted. Table 17 gives the
fits on the 121 labeled findings, and Table 18 gives them on the 82 labeled findings of the main labeled
set. The last row of each table gives score A at the frozen thresholds of Table 8.

Table 17. Threshold fits of the Study 5 scores to the 121 panel labels of arm 3.

| Score | Condition | Exact matches | Overestimates | Underestimates | Ordinal loss | Leave-one-out accuracy | Thresholds (Narrow, Disruptive, Debilitating) |
|---|---|---|---|---|---|---|---|
| A | Zero underestimates | 58 | 63 | 0 | 96 | 45.5% | 0.0000, 0.2132, 0.2132 |
| A | Underestimates permitted | 92 | 19 | 10 | 46 | 76.0% | 0.2399, 0.2399, 0.3077 |
| B | Zero underestimates | 58 | 63 | 0 | 90 | 44.6% | 0.0524, 0.2105, 0.2595 |
| B | Underestimates permitted | 93 | 14 | 14 | 42 | 70.2% | 0.2710, 0.2710, 0.3643 |
| C | Zero underestimates | 57 | 64 | 0 | 99 | 45.5% | 0.0150, 0.0864, 0.2448 |
| C | Underestimates permitted | 95 | 14 | 12 | 41 | 77.7% | 0.2336, 0.2336, 0.3228 |
| D | Zero underestimates | 57 | 64 | 0 | 95 | 45.5% | 0.0000, 0.0509, 0.1545 |
| D | Underestimates permitted | 98 | 13 | 10 | 34 | 76.0% | 0.1545, 0.1545, 0.1864 |
| E | Zero underestimates | 54 | 67 | 0 | 141 | 43.0% | 0.1476, 0.1667, 0.2214 |
| E | Underestimates permitted | 86 | 24 | 11 | 64 | 70.2% | 0.2595, 0.2595, 0.3071 |
| F | Zero underestimates | 53 | 68 | 0 | 137 | 43.0% | 0.1103, 0.1103, 0.2046 |
| F | Underestimates permitted | 84 | 28 | 9 | 73 | 68.6% | 0.2720, 0.2720, 0.2720 |
| C-R | Zero underestimates | 57 | 64 | 0 | 91 | 45.5% | 0.0150, 0.0864, 0.2448 |
| C-R | Underestimates permitted | 96 | 16 | 9 | 35 | 76.0% | 0.2336, 0.2336, 0.2951 |
| D-R | Zero underestimates | 57 | 64 | 0 | 90 | 44.6% | 0.0000, 0.0509, 0.1471 |
| D-R | Underestimates permitted | 98 | 13 | 10 | 31 | 76.0% | 0.1545, 0.1545, 0.1778 |
| A | Frozen thresholds | 54 | 36 | 31 | 74 | Not applicable | 0.1095, 0.3083, 0.4924 |

Table 18. Threshold fits of the Study 5 scores to the 82 panel labels of arm 3 in the main labeled set.

| Score | Condition | Exact matches | Overestimates | Underestimates | Ordinal loss | Leave-one-out accuracy | Thresholds (Narrow, Disruptive, Debilitating) |
|---|---|---|---|---|---|---|---|
| A | Zero underestimates | 41 | 41 | 0 | 55 | 46.3% | 0.0000, 0.2132, 0.2132 |
| A | Underestimates permitted | 63 | 9 | 10 | 28 | 74.4% | 0.2333, 0.2333, 0.3077 |
| B | Zero underestimates | 40 | 42 | 0 | 61 | 43.9% | 0.0524, 0.2105, 0.2595 |
| B | Underestimates permitted | 62 | 9 | 11 | 30 | 74.4% | 0.2710, 0.2710, 0.3362 |
| C | Zero underestimates | 39 | 43 | 0 | 68 | 45.1% | 0.0150, 0.1268, 0.2448 |
| C | Underestimates permitted | 62 | 11 | 9 | 33 | 74.4% | 0.2336, 0.2336, 0.3228 |
| D | Zero underestimates | 40 | 42 | 0 | 64 | 46.3% | 0.0000, 0.0783, 0.1545 |
| D | Underestimates permitted | 63 | 11 | 8 | 29 | 72.0% | 0.1267, 0.1267, 0.1969 |
| E | Zero underestimates | 37 | 45 | 0 | 94 | 42.7% | 0.1476, 0.1667, 0.2214 |
| E | Underestimates permitted | 56 | 16 | 10 | 48 | 67.1% | 0.2595, 0.2595, 0.3071 |
| F | Zero underestimates | 35 | 47 | 0 | 96 | 40.2% | 0.1103, 0.1103, 0.2046 |
| F | Underestimates permitted | 46 | 17 | 19 | 58 | 54.9% | 0.2720, 0.2720, 0.3481 |
| C-R | Zero underestimates | 39 | 43 | 0 | 61 | 45.1% | 0.0150, 0.1268, 0.2448 |
| C-R | Underestimates permitted | 62 | 11 | 9 | 28 | 74.4% | 0.2336, 0.2336, 0.3228 |
| D-R | Zero underestimates | 40 | 42 | 0 | 59 | 45.1% | 0.0000, 0.0783, 0.1471 |
| D-R | Underestimates permitted | 63 | 11 | 8 | 26 | 72.0% | 0.1267, 0.1267, 0.1969 |
| A | Frozen thresholds | 34 | 22 | 26 | 53 | Not applicable | 0.1095, 0.3083, 0.4924 |

No score fits the labels of arm 3 closely under the zero-underestimate condition. No score classifies
half of the 121 findings exactly, and the most is 58, against 84 of 94 for the model on the published
labels. The fit of score A has a Narrow threshold of 0.0000 and equal Disruptive and Debilitating
thresholds of 0.2132, so that fit predicts no finding Disruptive. At the frozen thresholds, score A
classifies 54 of the 121 findings exactly, overestimates 36 and underestimates 31.

### Candidate Verdict

The plan reports a score among B, C, D, C-R and D-R as a candidate when both of the following hold on the
135 findings, under the zero-underestimate condition.

- Its number of exact matches is at least that of score A.
- Its ordinal loss is no greater than that of score A.

Score B is a candidate, with 58 exact matches and an ordinal loss of 90, against 58 and 96 for score A.
Scores C, D, C-R and D-R are not candidates, because each has 57 exact matches. Score B is the score with
the most exact matches among the five. The plan sets the two conditions on the 135 findings only. On the
main labeled set alone, score B has 40 exact matches and an ordinal loss of 61, against 41 and 55 for
score A. Table 19
gives every finding whose severity level differs between score A and score B, each at the thresholds of
its zero-underestimate fit on the 135 findings. Three of the 21 findings have no panel label in arm 3.

Table 19. Findings whose severity level differs between score A and score B.

| ID | Level under score A | Level under score B | Panel label of arm 3 | Published panel label |
|---|---|---|---|---|
| G23 | Narrow | Disruptive | Minimal | Narrow |
| G25 | Narrow | Disruptive | None | Narrow |
| G26 | Narrow | Disruptive | Minimal | Narrow |
| G27 | Narrow | Disruptive | Minimal | Narrow |
| G28 | Narrow | Disruptive | Minimal | Narrow |
| G29 | Narrow | Disruptive | Minimal | Narrow |
| G36 | Narrow | Disruptive | Narrow | Minimal |
| G78 | Debilitating | Disruptive | None | Minimal |
| G79 | Debilitating | Disruptive | None | Narrow |
| G80 | Debilitating | Disruptive | Minimal | Narrow |
| G81 | Debilitating | Disruptive | Disruptive | Minimal |
| G89 | Narrow | Disruptive | Narrow | Narrow |
| G128 | Narrow | Disruptive | Minimal | Narrow |
| G98 | Debilitating | Narrow | Minimal | Narrow |
| G99 | Debilitating | Narrow | Minimal | Minimal |
| G101 | Debilitating | Disruptive | Disruptive | Minimal |
| G102 | Debilitating | Narrow | Minimal | Narrow |
| G108 | Debilitating | Narrow | Minimal | Minimal |
| G113 | Debilitating | Narrow | Minimal | Minimal |
| G114 | Debilitating | Narrow | Minimal | Narrow |
| G121 | Narrow | Disruptive | Minimal | Narrow |

The panel labels of this study come from prompted AI-model personas, and some narratives state excluded
facts, so the study can rank the scores and cannot validate one. Study 5 changes no constant of the model.
Because a candidate exists, the plan sends the same sheet under the same instruction to the human
assessors of Study 3 in each round, and the second round of Study 3 decides. A change to the base or to
the terms of the rating is a new version of the model, with the thresholds fitted again.

### Arms 2 and 4

The plan reports the Fleiss kappa and the fit figures of each score for the labels of arm 2 and of arm 4,
and they carry no verdict. In arm 2, Fleiss kappa is 0.710, 14 findings are 2-2 splits, and the 15
findings with no panel label are G21, G26, G30, G39, G53, G54, G60, G63, G67, G94, G101, G123, G128, G134
and G135. In arm 4, Fleiss kappa is 0.759, 10 findings are 2-2 splits, and the 16 findings with no panel
label are G25, G33, G35, G43, G44, G49, G53, G57, G58, G79, G85, G89, G91, G92, G96 and G110. Table 20
gives the fits to the 120 labels of arm 2, and Table 21 gives the fits to the 119 labels of arm 4.

Table 20. Threshold fits of the Study 5 scores to the 120 panel labels of arm 2.

| Score | Condition | Exact matches | Overestimates | Underestimates | Ordinal loss | Leave-one-out accuracy | Thresholds (Narrow, Disruptive, Debilitating) |
|---|---|---|---|---|---|---|---|
| A | Zero underestimates | 40 | 80 | 0 | 109 | 30.8% | 0.0000, 0.1595, 0.2399 |
| A | Underestimates permitted | 82 | 12 | 26 | 43 | 55.8% | 0.2399, 0.2774, 0.4908 |
| B | Zero underestimates | 37 | 83 | 0 | 116 | 28.3% | 0.0524, 0.1500, 0.2710 |
| B | Underestimates permitted | 85 | 19 | 16 | 38 | 70.8% | 0.2071, 0.3362, 0.4021 |
| C | Zero underestimates | 38 | 82 | 0 | 132 | 30.0% | 0.0150, 0.0150, 0.2448 |
| C | Underestimates permitted | 74 | 31 | 15 | 49 | 57.5% | 0.1139, 0.2336, 0.4228 |
| D | Zero underestimates | 38 | 82 | 0 | 128 | 30.0% | 0.0000, 0.0000, 0.1545 |
| D | Underestimates permitted | 79 | 20 | 21 | 43 | 58.3% | 0.0730, 0.1864, 0.2579 |
| E | Zero underestimates | 39 | 81 | 0 | 139 | 30.8% | 0.1476, 0.1976, 0.2214 |
| E | Underestimates permitted | 69 | 18 | 33 | 67 | 50.8% | 0.2548, 0.2857, 0.4262 |
| F | Zero underestimates | 36 | 84 | 0 | 144 | 29.2% | 0.1103, 0.1103, 0.2046 |
| F | Underestimates permitted | 69 | 29 | 22 | 72 | 55.0% | 0.2046, 0.2720, 0.3676 |
| C-R | Zero underestimates | 38 | 82 | 0 | 121 | 30.0% | 0.0150, 0.0150, 0.2448 |
| C-R | Underestimates permitted | 74 | 31 | 15 | 49 | 57.5% | 0.1139, 0.2336, 0.4228 |
| D-R | Zero underestimates | 38 | 82 | 0 | 121 | 29.2% | 0.0000, 0.0000, 0.1471 |
| D-R | Underestimates permitted | 79 | 20 | 21 | 43 | 58.3% | 0.0730, 0.1864, 0.2579 |
| A | Frozen thresholds | 73 | 29 | 18 | 50 | Not applicable | 0.1095, 0.3083, 0.4924 |

Table 21. Threshold fits of the Study 5 scores to the 119 panel labels of arm 4.

| Score | Condition | Exact matches | Overestimates | Underestimates | Ordinal loss | Leave-one-out accuracy | Thresholds (Narrow, Disruptive, Debilitating) |
|---|---|---|---|---|---|---|---|
| A | Zero underestimates | 72 | 47 | 0 | 82 | 57.1% | 0.1321, 0.2132, 0.2132 |
| A | Underestimates permitted | 93 | 11 | 15 | 42 | 71.4% | 0.3077, 0.3077, 0.3077 |
| B | Zero underestimates | 71 | 48 | 0 | 76 | 55.5% | 0.1500, 0.2105, 0.2595 |
| B | Underestimates permitted | 94 | 8 | 17 | 38 | 77.3% | 0.3362, 0.3362, 0.3643 |
| C | Zero underestimates | 54 | 65 | 0 | 100 | 42.9% | 0.0150, 0.0864, 0.2448 |
| C | Underestimates permitted | 93 | 15 | 11 | 42 | 77.3% | 0.2336, 0.2336, 0.3228 |
| D | Zero underestimates | 55 | 64 | 0 | 96 | 43.7% | 0.0000, 0.0509, 0.1545 |
| D | Underestimates permitted | 93 | 10 | 16 | 35 | 72.3% | 0.1545, 0.1864, 0.1969 |
| E | Zero underestimates | 52 | 67 | 0 | 137 | 41.2% | 0.1476, 0.1667, 0.2357 |
| E | Underestimates permitted | 86 | 23 | 10 | 62 | 71.4% | 0.2548, 0.2595, 0.3071 |
| F | Zero underestimates | 51 | 68 | 0 | 138 | 42.0% | 0.1103, 0.1103, 0.2046 |
| F | Underestimates permitted | 72 | 21 | 26 | 74 | 50.4% | 0.2720, 0.2720, 0.3481 |
| C-R | Zero underestimates | 54 | 65 | 0 | 92 | 42.9% | 0.0150, 0.0864, 0.2448 |
| C-R | Underestimates permitted | 93 | 15 | 11 | 37 | 75.6% | 0.2336, 0.2336, 0.3228 |
| D-R | Zero underestimates | 55 | 64 | 0 | 91 | 42.9% | 0.0000, 0.0509, 0.1471 |
| D-R | Underestimates permitted | 93 | 10 | 16 | 33 | 72.3% | 0.1545, 0.1864, 0.1969 |
| A | Frozen thresholds | 55 | 37 | 27 | 68 | Not applicable | 0.1095, 0.3083, 0.4924 |

### Replies

Table 22 gives, for each persona in each arm, the number of findings on which its three replies were not
the same level. Table 23 gives the replies that were not valid. A record holds one attempt, and a record
with no level is a reply that is not valid. The journal holds 6,489 records: one settled outcome for each
of the 6,480 requests and nine further attempts after a reply with no level.

Table 22. Findings on which the three replies of a persona were not the same level.

| Arm | Assessor (3pao) | Mission owner (mission) | Red team (redteam) | PMO (pmo) |
|---|---|---|---|---|
| 1 | 11 | 12 | 7 | 14 |
| 2 | 18 | 15 | 13 | 17 |
| 3 | 19 | 9 | 13 | 16 |
| 4 | 18 | 11 | 15 | 18 |

Table 23. Replies that were not valid.

| Arm | Records with no level | Requests with no level after three attempts | Records with the stop reason "refusal" |
|---|---|---|---|
| 1 | 4 | 1 | 5 |
| 2 | 0 | 0 | 0 |
| 3 | 0 | 0 | 0 |
| 4 | 6 | 0 | 0 |
| Total | 10 | 1 | 5 |

### Unmarked Findings

The list of 27 terms marks 125 of the 135 entries. Of the 10 unmarked findings, 8 have a panel label in
arm 3. Table 24 gives score A and the scores among B, C, D, C-R and D-R on those 8 findings, at the
thresholds of the zero-underestimate fit to the labels of arm 3. Score B is the candidate. The plan draws
no verdict from these figures.

Table 24. Scores on the 8 labeled findings among the 10 unmarked findings, at the thresholds fitted to the
labels of arm 3.

| Score | Exact matches | Overestimates | Underestimates | Ordinal loss |
|---|---|---|---|---|
| A | 3 | 5 | 0 | 7 |
| B | 4 | 4 | 0 | 5 |
| C | 4 | 4 | 0 | 5 |
| D | 4 | 4 | 0 | 5 |
| C-R | 4 | 4 | 0 | 5 |
| D-R | 4 | 4 | 0 | 5 |

### Limits of the Study 5 Labels

The Study 5 labels rank the scores and validate none. The labels come from prompted AI-model personas of
one model family, and the scenarios are the ones that the author wrote. Arm 1 also differs from the
published labels in the model version, which was not recorded for the published labels, and in the three
replies for each label, and the study cannot separate those effects from the effect of the prompt text.
The narratives and the asset contexts were not rewritten, so some state a fact that the instruction
excludes. The asset context of G135 states that the vulnerability is not in the KEV catalog. Arm 4 removed
the listed terms by the fixed rule of the plan, and the panel label changed on 2 of the 114 findings that
have a panel label in both arms. The removal changed the fact that some entries state. In G107 "no public
access" became "no access", and in G135 "no exploit evidence exists" became "no evidence exists". The
removal also left the entries of G92, G94 and G96 with the words "from the on the", and the PMO persona
replied six times that it could not grade them. Fourteen findings have no panel label in arm 3 and are
outside every fit figure of the study. G126, one of the two findings on which the cross-tenant
data-access term rests, is among them.

### Departures From the Plan in Study 5

Rule 6 of the plan requires that a departure during a study is stated with its results. The run departed
from the plan in three ways.

1. **The rule for a valid reply changed after 83 records.** The first run of the panel started on 10
   December 2026 and was stopped by hand after 83 records of arm 1, 132 seconds after its first record.
   In 35 of the 83 records the model wrote the level between the asterisks of Markdown emphasis, and the
   rule of 9 December 2026 read each such reply as not valid. Six requests had no valid reply after three
   attempts. The rule now deletes every asterisk and underscore from the first line before it reads the
   level. The prompts were not changed. The 83 records are not used, and the panel started again from an
   empty journal. The 83 records are published in `data/study5_replies_discarded.jsonl`, each with the
   level that the rule of 9 December 2026 gave it. The plan records the change and its reason. Arm 1 is
   the first panel of Study 2, so the change is a departure for Study 2 as well.
2. **Some replies have no level.** In arm 1, five attempts for G86 and the red-team persona ended with
   the stop reason "refusal", and four of them hold no level. The fifth holds the level Debilitating in
   its text and counts as a valid reply under the rule of the plan. The second of the three requests for that
   label has no level after three attempts, so the label of the persona is the median of the two levels
   that remain, as the plan states. In arm 4, six replies of the PMO persona state that the entry cannot
   be graded because it is incomplete: four for G94, one for G92 and one for G96. Each of those requests
   received a level on a later attempt. No arm stopped, and no persona was left with no level for a
   finding.
3. **The run stopped five times and resumed from its journal.** The plan describes one run of each arm
   and does not describe a stop. The panel ran on 11 December 2026 from 16:34:42 to 19:18:01 UTC, and
   Table 25 gives the stops. The runner was stopped once by hand, after the refusals on G86, and the
   scoring owner ruled that the run resumed unchanged. Three stops followed a failure of a sender command
   to refresh its credentials. After the third such stop, the sender commands received their credentials
   in another way: the runner passed them short-lived credentials when it started. The fifth stop followed
   the expiry of those credentials. At each resume the runner read the journal and sent the requests that
   had no settled outcome. Every record of the journal carries the same model version and the same
   `sender` value. Each system prompt and each user message has one digest across the whole journal,
   before and after each stop. The published configuration file does not
   record the stops. Its list of stopped arms names the arms that stopped with no labels, and it is
   empty.

Table 25. Stops of the Study 5 panel run on 11 December 2026.

| Stop | Last record before the stop (UTC) | First record after the resume (UTC) | Records in the journal at the stop | Cause |
|---|---|---|---|---|
| 1 | 17:37:43 | 17:46:00 | 2,612 | By hand, for a ruling of the scoring owner on the refusals on G86 |
| 2 | 17:46:02 | 17:47:00 | 2,619 | A sender command failed to refresh its credentials |
| 3 | 18:42:19 | 18:43:05 | 4,857 | A sender command failed to refresh its credentials |
| 4 | 18:47:09 | 18:47:58 | 5,041 | A sender command failed to refresh its credentials |
| 5 | 19:04:42 | 19:05:23 | 5,839 | The credentials of the sender commands expired |

## Study 2. First Panel

Study 2 of the validation plan measures how far the panel labels depend on the model family that produced
them. Arm 1 of Study 5 is the first panel of Study 2. It used the persona paragraphs and the arm 1
instruction of Study 5, the published sheet of each labeled set, and the rules of Study 5 for the three
replies and for a reply that is not valid. The departures stated for Study 5 apply to it. A panel label
of Study 2 is the severity level that three or four personas chose, and a 2-2 split has no panel label.

Fleiss kappa of the first panel is 0.821. Of the 135 findings, 122 have a panel label, and the 13 others
are 2-2 splits: G06, G11, G35, G38, G44, G48, G57, G62, G63, G88, G98, G111 and G116. Of the 122 findings
with a panel label, 106 carry the published panel label (86.9%). Table 26 gives the 16 findings whose
label differs. The fitting code fitted the thresholds of the model to the labels of the first panel under
the zero-underestimate condition: 0.0512, 0.3083 and 0.3935. That fit classifies 84 of the 122 findings
exactly, overestimates 38 and underestimates none, with an ordinal loss of 38 and a leave-one-out accuracy
of 67.2%. The fitted thresholds differ from the frozen thresholds by 0.0583 for Narrow, 0.0000 for
Disruptive and 0.0989 for Debilitating.

Table 26. Findings whose panel label in the first panel differs from the published panel label.

| ID | Label of the first panel | Published panel label |
|---|---|---|
| G02 | Narrow | Minimal |
| G19 | Narrow | Minimal |
| G36 | Narrow | Minimal |
| G58 | Debilitating | Disruptive |
| G75 | Debilitating | Disruptive |
| G77 | Narrow | Minimal |
| G78 | Narrow | Minimal |
| G81 | Narrow | Minimal |
| G83 | Debilitating | Disruptive |
| G125 | Disruptive | Debilitating |
| G126 | Disruptive | Debilitating |
| G93 | Disruptive | Debilitating |
| G94 | Disruptive | Debilitating |
| G101 | Narrow | Minimal |
| G120 | Narrow | Minimal |
| G130 | Disruptive | Debilitating |

The plan states that the published labels are robust to the model family when all of the following hold.
The first panel meets the first two criteria. The third reads the second panel.

- At least 85 percent of the findings with a panel label carry the published label. The first panel has
  86.9 percent.
- No finding differs from its published label by more than one severity level. In the first panel, the
  largest difference is one level.
- No threshold fitted to the labels of the second panel moves by more than 0.05 on the normalized score.
  This criterion reads the second panel, which has not run. The thresholds fitted to the labels of the
  first panel already move by more than that bound: 0.0583 for Narrow and 0.0989 for Debilitating.

The verdict of Study 2 waits for the second panel, on a model family from a different developer.

## Changed Model

The validation plan states a change to the terms of the rating in the section Model Change After the
FedRAMP Reply of 14 December 2026. The changed model removes the exposure-tier offset, the Privileges
Required and User Interaction offsets, the EPSS offset and the ransomware campaign offset. The plan fixed
the first fit of this section before it was run. The figures after the two later changes were first computed
before the plan stated those changes, as the section Changes After the First Fit states. The command
`go run . changed-model` computes every figure of this section from the files under `data/`, and the tests
assert each one. The figures of Table 27, Table 28, Table 31 and Tables 32 to 36 apply no KEV minimum
rating. The figures of the frozen model in this record stay as the record of that earlier model. Version
2.0 of the paper states the changed model after the changes, with the thresholds 0.1500, 0.3362 and
0.4714, as its model, without the two rules of the frozen model that the section Rules That Version 2.0
Removed states.

### First Fit

The adjusted score of the changed model in the first fit is score B of Study 5. The fitting code fitted
three thresholds to that score on the 94 findings of the main labeled set, with the published panel labels
and the zero-underestimate condition. Table 27 gives the fit beside the frozen model, and both models on
the 41 labeled findings outside the main labeled set.

Table 27. First fit of the changed model, beside the frozen model.

| Findings | Model | Exact matches | Overestimates | Underestimates | Ordinal loss | Leave-one-out accuracy | Thresholds (Narrow, Disruptive, Debilitating) |
|---|---|---|---|---|---|---|---|
| Main labeled set, 94 | Changed model | 84 | 10 | 0 | 10 | 86.2% | 0.1500, 0.3362, 0.4714 |
| Main labeled set, 94 | Frozen model | 84 | 10 | 0 | 10 | 89.4% | 0.1095, 0.3083, 0.4924 |
| Other labeled findings, 41 | Changed model | 28 | 8 | 5 | 13 | Not applicable | 0.1500, 0.3362, 0.4714 |
| Other labeled findings, 41 | Frozen model | 29 | 12 | 0 | 12 | Not applicable | 0.1095, 0.3083, 0.4924 |
| Main labeled set, 94 | Changed model after the changes | 84 | 10 | 0 | 10 | 86.2% | 0.1500, 0.3362, 0.4714 |
| Other labeled findings, 41 | Changed model after the changes | 31 | 9 | 1 | 10 | Not applicable | 0.1500, 0.3362, 0.4714 |

The last two rows are the changed model after the changes of the section Changes After the First Fit. On
the main labeled set the changed model classifies the same number of findings exactly as the frozen
model. It classifies G19 at its panel label, which the frozen model overestimates, and it overestimates
G55, which the frozen model classifies at its panel label. At the thresholds of the main labeled set, the
changed model underestimates five of the 41 other findings by one severity level: G93, G94, G95, G104 and
G106. Each has the published panel label Debilitating and the panel label Debilitating in arm 3 of Study
5. Table 28 gives every finding of the 135 whose severity level differs between the two models.

Table 28. Findings whose severity level differs between the frozen model and the changed model of the
first fit.

| ID | Frozen model | Changed model | Published panel label | Panel label of arm 3 |
|---|---|---|---|---|
| G19 | Narrow | Minimal | Minimal | Minimal |
| G55 | Disruptive | Debilitating | Disruptive | Debilitating |
| G92 | Disruptive | Narrow | Narrow | Minimal |
| G93 | Debilitating | Disruptive | Debilitating | Debilitating |
| G94 | Debilitating | Disruptive | Debilitating | Debilitating |
| G95 | Debilitating | Disruptive | Debilitating | Debilitating |
| G100 | Narrow | Minimal | Minimal | Minimal |
| G104 | Debilitating | Disruptive | Debilitating | Debilitating |
| G106 | Debilitating | Disruptive | Debilitating | Debilitating |
| G111 | Disruptive | Narrow | Narrow | Minimal |
| G112 | Debilitating | Disruptive | Disruptive | Debilitating |

The fit of score B to the panel labels of arm 3 is the row of Table 17: 58 of 121 findings exact, an
ordinal loss of 90 and the thresholds 0.0524, 0.2105 and 0.2595.

### Changes After the First Fit

The five underestimates have three causes. G93, G94 and G95 have no CVSS score and take the assumed vector
of the reported severity high, which has the base score 7.5. G106 lost the public-data-exposure term.
G104 has the same score as G109, 0.4667. The two findings differ in the exposure tier and in the EPSS
percentile, and the changed model reads neither.

The plan amendment of 15 December 2026 states two changes to the changed model. Both were selected after
the first fit, when the author knew the published panel labels. This is a departure from rule 6 of the plan,
which requires a change before the data of the affected study exist. The plan states the departure.

1. A finding takes the assumed vector of the reported severity critical, with the base score 9.1, when all
   of the following hold: the finding has no CVSS score and no CVSS vector, its reported severity is high,
   it reports a network port, it is not a declared misconfiguration, and the applied classification of the
   asset carries a High confidentiality requirement.
2. The public-data-exposure term stays, with its conditions unchanged, at +1.0 in place of +0.5. The size
   is the smallest of the sizes 0.5 to 1.5 in steps of 0.25 at which G106 classifies at its panel label.

The model has no third change for G104. No input of the changed model separates G104 from G109, which the
panel labeled Disruptive. The changed model after the changes underestimates G104 by one severity level,
and no rule of version 2.0 of the model raises it. G104 is in the KEV catalog, and a KEV listing acts in
the deadline calculation only.

### Rules That Version 2.0 Removed

The frozen model applied two rules after the severity level. Version 2.0 of the model applies neither.

1. The agency-count ceiling. The frozen model limited the rating for more than one agency by a grade
   from the confidentiality, integrity and availability requirements of the asset, and the ceiling did
   not lower the rating below the one-agency rating. Version 2.0 of the model does not apply it, because
   VER-EVA-EPA gives one rating for a severity level and an agency count, and a ceiling returns a lower
   one.
2. The KEV minimum rating. The frozen model rated a finding in the KEV catalog N4 or higher, and N2 or
   higher when its validated credit was at least 0.50. Version 2.0 of the model does not apply it,
   because a KEV listing is a fact about the likelihood of exploitation, and the rating estimates the
   impact if the vulnerability is exploited.

No rule that version 2.0 of the model removed or added changes a threshold or a figure of a fit in this
record. Both removed rules acted after the thresholds. Each requirement weight is 1.0, so the base score
of each finding is its CVSS v3.1 base score. The labeled sets hold no finding with no vector and no
reported severity, so the rule of version 2.0 for such a finding applies to no labeled finding. The
labeled sets hold no CVSS v4.0 vector, so the conversion applies to no labeled finding. The
second row of Table 30 is the one figure of the Changed Model section that applies the KEV minimum
rating of the frozen model.

Version 3.0 of the model changes one rule of the deadline calculation, the deadline of a finding after a
change of its timeframe (Section 5 and Equation 11 of the paper). It changes no rule and no input of the
rating, and no threshold, offset, term or cutoff. Each statement of this record about version 2.0 of the
model therefore holds for version 3.0, and no figure of a fit in this record changes. Version 3.0 of the
paper states the same rating calculation and the same thresholds as version 2.0.

### Fit After the Changes

The fit on the main labeled set is unchanged by the two changes: 84 of 94 findings exact, 10 overestimates,
no underestimate, an ordinal loss of 10, a leave-one-out accuracy of 86.2% and the thresholds 0.1500,
0.3362 and 0.4714. On the 41 other findings at those thresholds, 31 classify exactly, 9 are overestimated
and one is underestimated, with an ordinal loss of 10. The two changes move the normalized score of five
findings (Table 29).

Table 29. Findings whose normalized score the two changes move.

| ID | Changed model of the first fit | Changed model after the changes | Published panel label |
|---|---|---|---|
| G93 | 0.4286 | 0.5200 | Debilitating |
| G94 | 0.4286 | 0.5200 | Debilitating |
| G95 | 0.4286 | 0.5200 | Debilitating |
| G96 | 0.3929 | 0.4767 | Disruptive |
| G106 | 0.4286 | 0.4762 | Debilitating |

Table 30 counts the three models on the 135 labeled findings, each at its thresholds, with the frozen
model without and with its KEV minimum rating. In the row with the KEV minimum rating, a finding in the
KEV catalog is classified no lower than Debilitating, which is the level of that rating for an asset
that serves one agency.

Table 30. The three models on the 135 labeled findings, with the frozen model without and with its KEV
minimum rating.

| Model | Exact matches | Overestimates | Underestimates | Underestimated findings |
|---|---|---|---|---|
| Frozen model, without its KEV minimum rating | 113 | 22 | 0 | None |
| Frozen model, with its KEV minimum rating | 107 | 28 | 0 | None |
| Changed model of the first fit | 112 | 18 | 5 | G93, G94, G95, G104, G106 |
| Changed model after the changes (version 2.0) | 115 | 19 | 1 | G104 |

The changed model after the changes overestimates 19 findings: G11, G14,
G20, G36, G55, G57, G75, G77, G78, G81, G96, G99, G101, G108, G113, G116, G119, G120 and G131. G96 is a
one-level overestimate that the first change causes. Its score is 0.0052 above the Debilitating threshold,
and the score of G106 is 0.0048 above it.

The first change separates G94 from G112. The two findings have the same inputs to the frozen model, and
G112 is a declared misconfiguration. After the change G94 scores 0.5200 and G112 scores 0.4286, and each
classifies at its published panel label.

Table 31 gives every finding of the 135 whose severity level differs between the frozen model and the
changed model after the changes. Fitted to the panel labels of arm 3 under the zero-underestimate
condition, the changed model after the changes classifies 58 of the 121 labeled findings exactly, with 63
overestimates, an ordinal loss of 90, a leave-one-out accuracy of 44.6% and the thresholds 0.0524, 0.2105
and 0.2595. These are the figures of score B in Table 17.

Table 31. Findings whose severity level differs between the frozen model and the changed model after the
changes.

| ID | Frozen model | Changed model after the changes | Published panel label | Panel label of arm 3 |
|---|---|---|---|---|
| G19 | Narrow | Minimal | Minimal | Minimal |
| G55 | Disruptive | Debilitating | Disruptive | Debilitating |
| G92 | Disruptive | Narrow | Narrow | Minimal |
| G96 | Disruptive | Debilitating | Disruptive | Debilitating |
| G100 | Narrow | Minimal | Minimal | Minimal |
| G104 | Debilitating | Disruptive | Debilitating | Debilitating |
| G111 | Disruptive | Narrow | Narrow | Minimal |
| G112 | Debilitating | Disruptive | Disruptive | Debilitating |

### Fit After the Changes by Set and by Finding

This subsection gives four further sets of figures of the changed model after the changes. Each figure is
at the thresholds 0.1500, 0.3362 and 0.4714 of its fit on the main labeled set, against the published
panel labels. Table 32 gives the fit on each labeled set outside the main labeled set. The three rows sum
to the row of the 41 other labeled findings after the changes in Table 27. The underestimate on the
non-host set is G104 (Table 30).

Table 32. The changed model after the changes on each labeled set outside the main labeled set.

| Labeled set | Findings | Exact matches | Overestimates | Underestimates | Ordinal loss |
|---|---|---|---|---|---|
| Exposure set | 12 | 9 | 3 | 0 | 3 |
| Non-host set | 22 | 16 | 5 | 1 | 6 |
| Probe set | 7 | 6 | 1 | 0 | 1 |

G46 and G82 in the main labeled set and G115 in the non-host set are cross-tenant reads that the labeled
sets record without the declared cross-tenant class. Table 33 gives each under the changed model after
the changes, as its labeled set records it and with the declared cross-tenant class. The thresholds are
those of the fit on the main labeled set. Without the class, each classifies at its published panel
label, Disruptive. With the class, the cross-tenant term adds 5.0 to the adjusted score of each, and each
classifies Debilitating, one severity level above its published panel label.

Table 33. The three undeclared cross-tenant reads under the changed model after the changes, without and
with the declared cross-tenant class.

| ID | Published panel label | Adjusted score without the class | Normalized score without the class | Severity level without the class | Adjusted score with the class | Normalized score with the class | Severity level with the class |
|---|---|---|---|---|---|---|---|
| G46 | Disruptive | 7.8000 | 0.3714 | Disruptive | 12.8000 | 0.6095 | Debilitating |
| G82 | Disruptive | 7.8000 | 0.3714 | Disruptive | 12.8000 | 0.6095 | Debilitating |
| G115 | Disruptive | 7.8000 | 0.3714 | Disruptive | 12.8000 | 0.6095 | Debilitating |

The changed model after the changes overestimates ten findings of the main labeled set. Table 34 sets
them beside the eight findings of the main labeled set with the published panel label Minimal that the
frozen model classifies Narrow. The section Initial Fit names the same eight as low-severity findings that
the panel separates from Narrow findings by finding type. Seven of the ten overestimates are among the
eight: G11, G14, G20, G36, G77, G78 and G81. The changed model after the changes classifies G19, the
eighth, at its published panel label. The other three overestimates are G55, G57 and G75.

Table 34. The ten overestimates of the changed model after the changes on the main labeled set, and the
eight findings with the published panel label Minimal that the frozen model classifies Narrow.

| ID | Overestimated by the changed model after the changes | Published panel label Minimal and classified Narrow by the frozen model |
|---|---|---|
| G11 | Yes | Yes |
| G14 | Yes | Yes |
| G19 | No | Yes |
| G20 | Yes | Yes |
| G36 | Yes | Yes |
| G55 | Yes | No |
| G57 | Yes | No |
| G75 | Yes | No |
| G77 | Yes | Yes |
| G78 | Yes | Yes |
| G81 | Yes | Yes |

Nineteen labeled findings carry no CVSS score and take an assumed vector: the twelve findings of the
exposure set, G107, G110, G112, G113 and G114 of the non-host set, and G130 and G131 of the probe set.
Under the changed model after the changes, 14 of the 19 classify at their published panel label, 5
classify above it and none classifies below it (Table 35).

Table 35. The 19 labeled findings with no CVSS score under the changed model after the changes, against
their published panel labels.

| Findings | At the published panel label | Above it | Below it | Findings above it |
|---|---|---|---|---|
| 19 | 14 | 5 | 0 | G96, G99, G101, G113, G131 |

Table 36 gives three of the 19. G99 and G113 have the published panel label Minimal and the adjusted
score 3.7000, and the changed model after the changes classifies each Narrow. G102 has the published
panel label Narrow and the lower adjusted score 3.3000. No thresholds therefore classify G99 and G113
as Minimal without an underestimate of G102.

Table 36. Three findings with no CVSS score under the changed model after the changes.

| ID | Adjusted score | Normalized score | Severity level | Published panel label |
|---|---|---|---|---|
| G99 | 3.7000 | 0.1762 | Narrow | Minimal |
| G113 | 3.7000 | 0.1762 | Narrow | Minimal |
| G102 | 3.3000 | 0.1571 | Narrow | Narrow |

### Limits of the Changed Model Fit

1. The published panel labels were recorded while the labeling sheet showed the CVSS base score, the exposure
   tier and the exploitability signals. The fit therefore sets thresholds, and it does not test the change of
   terms.
2. The two changes were fitted to findings that the first fit underestimated, and no labeled finding that
   tests them was held out. The figures of Table 30 do not show that the changes generalize.
3. Both changes read facts that the removed exposure-tier offset also read: a network port that the
   finding reports, and public access to stored data.
4. The changed model keeps the CVSS base score as the base, and the base score holds exploitability
   metrics.
5. The changed model after the changes underestimates G104 by one severity level, and no rule of
   version 2.0 of the model raises it. The thresholds were not fitted again after the removal of the KEV
   minimum rating, because a value of version 2.0 does not change without a study with an independent
   reference. G104 is in the KEV catalog, so in the deadline calculation it is likely exploitable, and
   its deadline is not later than the CISA due date when the KEV entry has one.
6. The ten findings of the main labeled set that the changed model overestimates are G11, G14, G20, G36,
   G55, G57, G75, G77, G78 and G81. The zero-underestimate fit classifies 84 of the 94 findings exactly.
7. The human labels of Study 3 are the first labels that can test the changed model.

## Backtest of the Exploitability Test on Public Data

Section 5 of the white paper states the exploitability test. One of its seven conditions, the LEV
condition, holds when the LEV value of the CVE is at least the LEV cutoff. The first rule of the model was
an LEV cutoff of 0.10, with the LEV value computed over every stored day of EPSS scores. A sum over every
stored day grows with the number of stored days. This section states a backtest of the exploitability
test on public data and the figures of three rules of the LEV condition that it compared. The three rules
are 0.10 over every stored day, 0.50 over every stored day and 0.50 over the last 365 days. Section 5.1
of the white paper states the rule of 0.50 over the last 365 days. The method of the backtest was fixed
before the first figure existed, and the backtest sets no pass bar.

### Inputs and Terms

The backtest read the public sources of Table 37. The inputs are not in this repository.
`data/backtest_inputs.json` names each input file with its size and SHA-256, so that a reader can check
a download against the record. The command `go run . backtest -sweep`, which the README describes,
computes every figure of this section from the downloads and writes the record files under `data/`. The
tests recompute the figures of the three rules and the five rows of Table 40 from
`data/backtest_sweep.json`, without the downloads.

Table 37. Public inputs of the backtest.

| Source | Files | Period or content |
|---|---|---|
| Daily EPSS score files | 644, with no missing day | 17 March 2025 to 20 December 2026 |
| CISA KEV catalog | 1 | 1,861 entries on 20 December 2026 |
| NVD yearly feeds in the 2.0 format | 25 | 2002 to 2026 |

Table 38 defines the terms of this section.

Table 38. Terms of the backtest.

| Term | Definition |
|---|---|
| Day read | The day on which a value is computed. |
| Scored CVE | A CVE that has an EPSS score in a daily file of the period on or before the day read. |
| EPSS percentile condition | The EPSS percentile of the CVE is at least 0.95. The percentile is read from the latest daily file on or before the day read that holds the CVE. |
| LEV value | One minus the product of the daily terms 1 - (EPSS score / 30), taken over each daily file of the window that holds the CVE, with the EPSS score of the CVE in that file. This is the daily equation of LEV. |
| LEV value over every stored day | The LEV value with the window from 17 March 2025 to the day read. |
| LEV value over the last 365 days | The LEV value with the window of the 365 days that end on the day read. A day read with fewer than 365 days from 17 March 2025 to it, counted with both ends, has no value for this window. |
| LEV condition | The LEV value is at least the LEV cutoff. |
| LEV-only CVE | A scored CVE that satisfies the LEV condition and not the EPSS percentile condition. |
| Snapshot day | The first day of each month from 1 April 2025, and 20 December 2026. |
| Listed within 90 days | Not in the KEV catalog on the snapshot day, and added to it from the next day to 90 days after the snapshot day. |
| Rate ratio | The share of a group that is listed within 90 days, divided by the same share of all scored CVEs that are not in the KEV catalog on the snapshot day. Each count is summed over the snapshot days that have 90 days after them on or before 20 December 2026, so a CVE counts once for each such snapshot day on which it is in the group. |

### Results

Table 39 gives the three rules on 20 December 2026. The first two columns are shares of the 431,890
scored CVEs on that day. The last column counts the KEV catalog entries on that day whose CVE satisfies
the LEV condition. Each of the 1,861 catalog entries has an EPSS score on or before that day. On the same
day the EPSS percentile condition held for 5.0% of scored CVEs.

Table 39. The three rules of the LEV condition on 20 December 2026.

| Rule | Scored CVEs at the LEV condition | LEV-only CVEs | KEV catalog entries at the LEV condition |
|---|---|---|---|
| 0.10 over every stored day | 35.6% | 30.6% | 1,756 of 1,861 (94.4%) |
| 0.50 over every stored day | 10.2% | 5.4% | 1,536 of 1,861 (82.5%) |
| 0.50 over the last 365 days | 7.4% | 2.6% | 1,477 of 1,861 (79.4%) |

Table 40 gives the KEV listings within 90 days of the LEV-only CVEs and of all scored CVEs, with the
counts behind each rate ratio. Each rule has a row over its own snapshot days. The two rules over every
stored day also have a row over the 6 snapshot days of the rule of 0.50 over the last 365 days, so that
the three rules are compared over the same period.

Table 40. KEV listings within 90 days, summed over the snapshot days.

| Rule | Snapshot days | LEV-only CVEs | Listed within 90 days | All scored CVEs not in the KEV catalog | Listed within 90 days | Rate ratio |
|---|---|---|---|---|---|---|
| 0.10 over every stored day | 18 | 886,962 | 61 | 5,571,301 | 544 | 0.7043 |
| 0.10 over every stored day | 6 | 457,751 | 26 | 2,051,140 | 173 | 0.6734 |
| 0.50 over every stored day | 18 | 176,043 | 19 | 5,571,301 | 544 | 1.1053 |
| 0.50 over every stored day | 6 | 109,577 | 15 | 2,051,140 | 173 | 1.6230 |
| 0.50 over the last 365 days | 6 | 87,526 | 15 | 2,051,140 | 173 | 2.0319 |

The 18 snapshot days are the first days of the months from April 2025 to September 2026. The 6 snapshot
days are the first days of the months from April 2026 to September 2026. They are the snapshot days
that have 365 days of history up to them and 90 days after them on or before 20 December 2026. The
backtest computes no interval for a rate ratio.

Over the 6 snapshot days, the LEV-only CVEs were listed within 90 days at 0.6734 times the rate of all
scored CVEs under the rule of 0.10 over every stored day, at 1.6230 times under the rule of 0.50 over
every stored day, and at 2.0319 times under the rule of 0.50 over the last 365 days. The two rules at
0.50 hold the same 15 counted listings, which are 7 distinct CVEs, counted 15 times over the 6 snapshot
days. The window of the last 365 days removes 22,051 counted LEV-only CVEs, and none of them was listed
within 90 days. A rate ratio over 18 snapshot days and one over 6 snapshot days sum different periods,
and this section does not compare them.

The LEV value over every stored day grows with the number of stored days. Under the rule of 0.10 over
every stored day, the LEV condition held for 5.2% of scored CVEs on 1 April 2025, after 16 stored days,
and for 35.6% on 20 December 2026, after 644. With a window of 180 or 90 days and an LEV cutoff of 0.50
or above, the share of LEV-only CVEs on 20 December 2026 is under 0.01%. `data/backtest_sweep.json`
holds the figures of 24 rules: the LEV cutoffs 0.10, 0.20, 0.30, 0.50, 0.70 and 0.90, each over every
stored day and over the last 365, 180 and 90 days.

### Coverage of the KEV Catalog

A share of the KEV catalog at the LEV condition reads coverage only. Under the rule of 0.10 over every
stored day it was 94.4%, while the LEV-only CVEs of that rule were listed less often than all scored
CVEs. NIST CSWP 41, section 7.3, reports "Even at a threshold of 0.1, the LEV list does not provide more
than 60 % coverage". The measure of this backtest is the share of the KEV catalog entries on 20 December
2026 whose CVE satisfies the LEV condition under the rule of 0.10 over every stored day. Its denominator
is the 1,861 entries of the catalog on that day. NIST CSWP 41 measured its coverage figure with its
30-day equation and leaves the comparison with the daily equation for future work. This backtest
computes the LEV value with the daily equation. It did not repeat the measurement of NIST CSWP 41.

### Limits of the Backtest

1. The figures of Table 40 for the rule of 0.50 over the last 365 days rest on 6 snapshot days, and its
   rate ratio rests on 7 distinct CVEs, counted 15 times over the 6 snapshot days, among the listed
   LEV-only CVEs.
2. The summed counts of Table 40 count a CVE once for each snapshot day on which it is in the group.
   They are not counts of distinct CVEs. `data/backtest_sweep.json` holds, for each summed group, the
   count of distinct CVEs behind its summed count of listings.
3. The backtest computes no interval for a rate ratio.
4. The period starts on 17 March 2025, the first day of an EPSS model version, and the EPSS model
   version changed again on 15 June 2026. The LEV value over every stored day reads at most 644 daily
   files.
5. The backtest sets no pass bar. It reports the figures.
6. The backtest reads the CVSS vector of a CVE from the NVD feeds as downloaded on 21 December 2026. The
   vector is the same for each read of a listing, and it is not the vector that NVD held on the day read.
7. The KEV catalog of 20 December 2026 does not hold a CVE that was removed from the catalog before that
   day. The backtest does not count such a CVE as listed.
8. The LEV value of the backtest differs in two cases from the LEV value that an implementation computes
   from stored EPSS history, as the exploitability dossier states the rule. In the first case, every
   EPSS score of a CVE falls before the window. The backtest gives the LEV value 0, and an
   implementation that reads stored scores gives no LEV value. Both fail every LEV cutoff above 0. In
   the second case, the day read has fewer days of history than the window. The backtest gives no
   value, and an implementation that holds less stored history than the window sums the days that it
   holds.

## Residual Study of the Fit to the Panel Labels of Arm 3

The fit of the changed model after the changes to the 121 panel labels of arm 3 of Study 5 classifies 58
findings exactly and overestimates 63 under the zero-underestimate condition. The residual study states
which findings bound each threshold of that fit, which findings a fit with underestimates permitted
underestimates, how the fit moves when findings are left out, and two tests of the cause of a mismatch.
The command `go run . study5-residuals`, which the README describes, computes every figure of this
section from the files under `data/`. The study changes no constant of the model.

The panel labels of arm 3 come from prompted personas of one AI model family. They are not an
independent reference. A fit to them ranks scores and does not validate one.

Table 41 gives the panel labels of arm 3 by the asset classification of the finding. The most common
label of each classification is the label of 100 of the 121 findings, and no classification has two
most common labels.

Table 41. Panel labels of arm 3 by asset classification.

| Classification | Minimal | Narrow | Disruptive | Debilitating | Findings | Most common label | Findings with the most common label |
|---|---|---|---|---|---|---|---|
| Boundary Asset | 2 | 1 | 0 | 8 | 11 | Debilitating | 8 |
| ID, Secrets & Control | 1 | 0 | 0 | 11 | 12 | Debilitating | 11 |
| Multi-Tenant Federal Data Store | 0 | 1 | 1 | 21 | 23 | Debilitating | 21 |
| Single-Tenant Federal Data Store | 1 | 0 | 3 | 8 | 12 | Debilitating | 8 |
| Fed Processing | 2 | 2 | 11 | 3 | 18 | Disruptive | 11 |
| Non-Fed Processing | 21 | 0 | 0 | 0 | 21 | Minimal | 21 |
| Ancillary | 20 | 4 | 0 | 0 | 24 | Minimal | 20 |
| Total | 47 | 8 | 15 | 51 | 121 | n/a | 100 |

Table 42 classifies the 121 findings at three sets of thresholds: the zero-underestimate fit, the fit
with underestimates permitted, and the thresholds of the changed model after the changes fitted to the
main labeled set.

Table 42. Classification of the 121 findings with a panel label in arm 3 at three sets of thresholds.

| Thresholds | Values | Exact | Overestimates | Underestimates | Ordinal loss | Overestimated by two levels or more | Underestimated by two levels or more |
|---|---|---|---|---|---|---|---|
| Zero-underestimate fit | 0.0524, 0.2105, 0.2595 | 58 | 63 | 0 | 90 | 18 | 0 |
| Fit with underestimates permitted | 0.2710, 0.2710, 0.3643 | 93 | 14 | 14 | 42 | 8 | 3 |
| Fit of the changed model after the changes to the main labeled set | 0.1500, 0.3362, 0.4714 | 56 | 34 | 31 | 70 | 2 | 3 |

Under the zero-underestimate condition a threshold does not exceed the lowest normalized score among the
findings labeled at or above its level. G03, labeled Narrow at a normalized score of 0.0524, sets the
Narrow threshold at 0.0524. G81, labeled Disruptive at 0.2114, bounds the Disruptive threshold of
0.2105. G37, labeled Debilitating at 0.2619, bounds the Debilitating threshold of 0.2595. The fit with
underestimates permitted underestimates 14 findings: G03, G16, G18, G20, G35, G36, G37, G38, G48, G77,
G81, G83, G89 and G101. The zero-underestimate fit on the other 107 findings classifies 93 exactly and
overestimates 14, with an ordinal loss of 24, at 0.2714, 0.2714 and 0.3643, and its leave-one-out
exact share is 86.9%.

Table 43 gives a greedy removal. Each step removes the finding whose removal gives the most exact
matches of the zero-underestimate fit on the findings that remain. A tie takes the lower ordinal loss,
then the identifier that sorts first.

Table 43. The first steps of the greedy removal from the 121 findings.

| Step | Removed | Findings | Exact | Share | Ordinal loss | Thresholds |
|---|---|---|---|---|---|---|
| 0 | none | 121 | 58 | 47.9% | 90 | 0.0524, 0.2105, 0.2595 |
| 1 | G03 | 120 | 71 | 59.2% | 76 | 0.1500, 0.2105, 0.2595 |
| 2 | G20 | 119 | 79 | 66.4% | 67 | 0.1767, 0.2105, 0.2595 |
| 3 | G81 | 118 | 80 | 67.8% | 59 | 0.1767, 0.2500, 0.2595 |

Steps 4 to 20 remove, in order, G111, G132, G24, G30, G34, G50, G58, G63, G92, G26, G27, G97, G109,
G114, G117, G12 and G121. From step 3 to step 20 the exact matches stay at 80, the ordinal loss falls at
each step from 59 to 21, and the thresholds end at 0.1767, 0.2500 and 0.2571 on 101 findings.

The study computes two tests of cause for each finding. The label test holds when the four personas of
arm 3 gave different levels, when the panel label of arm 4 differs from that of arm 3 or is absent, or
when a persona of arm 3 did not give the same level in all its replies. No reply of arm 3 lacks a
level. The base test holds when the model, at its fit with underestimates permitted, does not classify
the finding at its panel label and score D of Study 5, at its own fit with underestimates permitted,
does. Score D takes the CVSS v3.1 Impact sub score as its base. On the same 121 findings, score D with
underestimates permitted classifies 98 exactly, overestimates 13 and underestimates 10, with an ordinal
loss of 34, at 0.1545, 0.1545 and 0.1864.

Table 44. Findings of three groups by the two tests of cause.

| Group | Findings | Label test only | Base test only | Both | Neither |
|---|---|---|---|---|---|
| Overestimates at the zero-underestimate fit | 63 | 16 | 2 | 2 | 43 |
| Exact matches at the zero-underestimate fit | 58 | 14 | 1 | 3 | 40 |
| Mismatches at the fit of the changed model after the changes to the main labeled set | 65 | 17 | 3 | 5 | 40 |

### Limits of the Residual Study

1. The panel labels of arm 3 are panel labels of one AI model family, and the labels of Study 5
   informed the model. They are not an independent reference.
2. Neither test of cause holds for 43 of the 63 overestimates, and the study does not name their cause.
3. The greedy removal is a search over the labeled findings. It removes no finding from a study, and
   the validation plan removes no finding from a study after its labels are recorded.

## Bootstrap Intervals of the Thresholds

Each threshold of a zero-underestimate fit is set by the score of one finding. The bootstrap measures
how far each threshold moves when the findings of a fit are drawn again. Each replicate draws n
findings with replacement from the n findings of a fit, each finding equally likely, and fits the three
thresholds to the drawn findings with no underestimate permitted. Each fit has 2,000 replicates, drawn
from its own PCG generator with the seed 20261221 as its first word and 0 as its second. The percentile
p is the value at rank p times B, rounded up, of the B replicate values in ascending order. The
command `go run . bootstrap` computes every figure of this section.

Fit 1 is the frozen model on the 94 findings of the main labeled set against the published panel
labels. Fit 2 is the changed model after the changes on the same findings and labels. Fit 3 is the
changed model after the changes on the 121 findings with a panel label in arm 3 of Study 5, against
those labels. Fits 1 and 2 have the same 94 findings, so their replicates resample the same index sets.

Table 45. Bootstrap percentiles of each threshold, from 2,000 replicates of each fit.

| Fit | Threshold | Value of the fit | Percentile 2.5 | Percentile 50 | Percentile 97.5 | Distinct values | Replicates equal to the value of the fit |
|---|---|---|---|---|---|---|---|
| Fit 1 | Narrow | 0.1095 | 0.1012 | 0.1095 | 0.1321 | 20 | 1,079 (53.9%) |
| Fit 1 | Disruptive | 0.3083 | 0.3012 | 0.3083 | 0.3164 | 20 | 810 (40.5%) |
| Fit 1 | Debilitating | 0.4924 | 0.4867 | 0.4924 | 0.5301 | 25 | 1,125 (56.2%) |
| Fit 2 | Narrow | 0.1500 | 0.1333 | 0.1500 | 0.1814 | 15 | 832 (41.6%) |
| Fit 2 | Disruptive | 0.3362 | 0.3320 | 0.3362 | 0.3476 | 18 | 1,093 (54.6%) |
| Fit 2 | Debilitating | 0.4714 | 0.4613 | 0.4714 | 0.5126 | 24 | 815 (40.8%) |
| Fit 3 | Narrow | 0.0524 | 0.0524 | 0.0524 | 0.1810 | 17 | 1,257 (62.8%) |
| Fit 3 | Disruptive | 0.2105 | 0.2081 | 0.2105 | 0.2710 | 27 | 807 (40.4%) |
| Fit 3 | Debilitating | 0.2595 | 0.2548 | 0.2595 | 0.3362 | 24 | 815 (40.8%) |

The column Distinct values counts the replicate values as the fit computes them, and the column
Replicates equal to the value of the fit compares each replicate value with the value of the fit as
both print to four decimal places.

Table 46 classifies, in each replicate, the findings that the replicate did not draw, at the
thresholds fitted to the replicate. The means are taken over the replicates that left at least one
finding out. In each fit no replicate drew every finding, and each replicate drew a finding of each
severity level.

Table 46. Classification of the findings that a replicate did not draw.

| Fit | Mean share of exact matches | Mean share of underestimates | Replicates with at least one underestimate |
|---|---|---|---|
| Fit 1 | 87.8% | 1.2% | 451 of 2,000 (22.6%) |
| Fit 2 | 86.7% | 2.7% | 1,165 of 2,000 (58.2%) |
| Fit 3 | 49.7% | 3.7% | 1,503 of 2,000 (75.1%) |

### Limits of the Bootstrap Intervals

1. The replicates draw from the labeled findings. The intervals do not measure the error of a threshold
   on findings outside the labeled sets.
2. Fit 3 rests on the panel labels of arm 3, with the limits of the residual study.
3. An interval changes no threshold.

## Study 4, Part A

The validation plan states Part A of Study 4 and its amendment of 21 December 2026. Part A has three
analyses on the existing labels: the sensitivity of the severity level to each offset, a score derived
from the CVSS v3.1 environmental equation, and the three classification-first forms of the score that
the amendment adds. The first two analyses are computed for the frozen model and for the changed model
after the changes, and the third for the changed model after the changes. Each analysis is computed
against the published panel labels of the 135 findings and against the panel labels of arm 3 of Study
5 on the 121 findings that have one. The command `go run . study4-a` computes every figure of this
section. Part A changes no constant of the model.

The command checks three positive controls before the analyses, and each holds. The recomputed
adjusted score of each model equals its recorded score on each of the 135 findings. With no variation,
the frozen model at 0.1095, 0.3083 and 0.4924 classifies 113 of the 135 findings exactly, overestimates
22 and underestimates none, and the changed model after the changes at 0.1500, 0.3362 and 0.4714
classifies 115 exactly, overestimates 19 and underestimates 1, as the first and the last rows of
Table 30 state. With every requirement at Medium and no modified metric, the environmental score
equals the CVSS v3.1 base score for each of the 116 findings that have a vector.

The two CVSS v3.1 equations differ on other vectors, and the test `equation_census_test.go` computes
the two figures that compare them. A base vector is a vector of the eight CVSS v3.1 base metrics, and
there are 2,592. With every requirement at Medium and no modified metric, the environmental score
differs from the base score for 80 of the 2,592 base vectors, each with Scope Changed, by 0.1. The
base equation with requirement weights of 1.0 gives the base score of every base vector. The second
figure compares two forms of the countermeasure credit over 3,552 pairs. A pair is a base vector V and
the same vector V' with one to three of its High Confidentiality, Integrity and Availability metrics
set to Low. The credit 1 - B(V') / B(V), with B the base score, differs from the credit
1 - E(V') / B(V), with E the environmental score, for 57 pairs, each with Scope Changed, by at most
0.0145. With both scores from the environmental equation, 1 - E(V') / E(V), the credit differs from
1 - B(V') / B(V) for 398 pairs, by at most 0.0282.

### Analysis 1. Sensitivity of the Severity Level to Each Offset

Each offset is set to zero, to half its size and to twice its size, alone, with every other constant
held. The thresholds are then fitted again under the zero-underestimate condition, and the normalizing
maximum stays 21.0. Table 47 gives the fit after each classification offset is set to zero. Each cell
gives the exact matches and then the overestimates. No fit of Table 47 underestimates a finding.

Table 47. Exact matches and overestimates after the fit, with one classification offset set to zero.

| Offset set to zero | Size | Frozen model, published panel labels | Frozen model, panel labels of arm 3 | Changed model after the changes, published panel labels | Changed model after the changes, panel labels of arm 3 |
|---|---|---|---|---|---|
| None | n/a | 113 and 22 | 58 and 63 | 114 and 21 | 58 and 63 |
| Boundary Asset | +2.50 | 117 and 18 | 58 and 63 | 117 and 18 | 59 and 62 |
| ID, Secrets & Control | +2.00 | 89 and 46 | 57 and 64 | 89 and 46 | 57 and 64 |
| Multi-Tenant Federal Data Store | +2.00 | 85 and 50 | 58 and 63 | 98 and 37 | 56 and 65 |
| Single-Tenant Federal Data Store | +1.00 | 114 and 21 | 57 and 64 | 112 and 23 | 57 and 64 |
| Non-Fed Processing | -1.00 | 110 and 25 | 58 and 63 | 110 and 25 | 58 and 63 |
| Ancillary | -2.00 | 100 and 35 | 56 and 65 | 106 and 29 | 60 and 61 |

On the published panel labels, the ID, Secrets & Control offset or the Multi-Tenant Federal Data Store
offset set to zero lowers the exact matches after the fit by 24 or more for the frozen model and by 16
or more for the changed model after the changes. On the panel labels of arm 3, any one classification
offset set to zero changes the exact matches after the fit by 2 or fewer for either model.

An offset is reported as not tested when it applies to fewer than five labeled findings or when none
of its three variations changes a severity level. For both models and both sets of labels, the three
proximate-vulnerability offsets are not tested. For the frozen model, the EPSS percentile offset, the
ransomware campaign offset and the offset for Privileges Required and User Interaction both required
are also not tested. The Fed Processing offset has a size of 0 in both models, and the
Public-Authenticated and Privileges Required Low offsets of the frozen model have a size of 0. The
command prints every variation of every offset.

### Analysis 2. A Score Derived From the CVSS v3.1 Environmental Equation

Form 1 of the derived score is the CVSS v3.1 environmental score of the vector of the finding. Form 2
adds the terms of the model that have no environmental metric, at their values in the model. Of the
135 findings, 19 have no CVSS v3.0 or v3.1 vector, and Analysis 2 leaves them out: G91 to G102, G107,
G110, G112, G113, G114, G130 and G131. Each score is fitted with no underestimate permitted on the same
findings and labels. A form is a candidate when its exact matches are at least those of the model and
its underestimates are no more than those of the model.

Table 48. The two forms of the derived score beside each model.

| Model and labels | Score | Exact | Overestimates | Underestimates | Ordinal loss | Leave-one-out | Thresholds | Kendall tau-b with the adjusted score | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| Frozen model, published panel labels, 116 findings | The model | 101 | 15 | 0 | 15 | 86.2% | 0.1095, 0.3083, 0.4983 | n/a | n/a |
| Frozen model, published panel labels, 116 findings | Form 1 | 63 | 53 | 0 | 56 | 51.7% | 0.1167, 0.2881, 0.3167 | 0.8336 | not a candidate |
| Frozen model, published panel labels, 116 findings | Form 2 | 90 | 26 | 0 | 26 | 76.7% | 0.1167, 0.2881, 0.4250 | 0.8437 | not a candidate |
| Frozen model, panel labels of arm 3, 103 findings | The model | 51 | 52 | 0 | 72 | 46.6% | 0.0000, 0.2132, 0.2132 | n/a | n/a |
| Frozen model, panel labels of arm 3, 103 findings | Form 1 | 53 | 50 | 0 | 77 | 47.6% | 0.1071, 0.1786, 0.2214 | 0.8441 | candidate |
| Frozen model, panel labels of arm 3, 103 findings | Form 2 | 53 | 50 | 0 | 77 | 47.6% | 0.1071, 0.1786, 0.2214 | 0.8551 | candidate |
| Changed model after the changes, published panel labels, 116 findings | The model | 100 | 16 | 0 | 16 | 83.6% | 0.1500, 0.3362, 0.4648 | n/a | n/a |
| Changed model after the changes, published panel labels, 116 findings | Form 1 | 58 | 58 | 0 | 70 | 48.3% | 0.1452, 0.3048, 0.3048 | 0.8247 | not a candidate |
| Changed model after the changes, published panel labels, 116 findings | Form 2 | 87 | 29 | 0 | 29 | 72.4% | 0.1452, 0.3405, 0.4310 | 0.8516 | not a candidate |
| Changed model after the changes, panel labels of arm 3, 103 findings | The model | 50 | 53 | 0 | 77 | 44.7% | 0.0524, 0.2105, 0.2595 | n/a | n/a |
| Changed model after the changes, panel labels of arm 3, 103 findings | Form 1 | 53 | 50 | 0 | 84 | 47.6% | 0.1286, 0.2071, 0.2452 | 0.8276 | candidate |
| Changed model after the changes, panel labels of arm 3, 103 findings | Form 2 | 53 | 50 | 0 | 84 | 47.6% | 0.1286, 0.2071, 0.2452 | 0.8473 | candidate |

On the published panel labels neither form is a candidate for either model. On the panel labels of
arm 3 both forms are candidates for both models, with 53 exact matches against 51 for the frozen model
and 50 for the changed model after the changes. The command lists each finding whose severity level
differs between a model and a form.

### Analysis 3. Three Classification-First Forms

The amendment adds three forms of the changed model after the changes. Each gives the asset
classification more effect on the severity level than the classification offset gives. The
scaled-offset form multiplies the seven classification offsets by one factor of 1, 2, 3, 4, 6 or 8,
and a factor of 1 gives the changed model after the changes. The weight form removes the
classification offset and multiplies the base score by a weight of the classification, from 0.25 to
2.00 in steps of 0.25. The range form limits the severity level of a finding to a range of levels of
its classification. At each value of the parameters the thresholds are fitted with no underestimate
permitted, and the value taken gives the smallest ordinal loss, then the most exact matches. The weight
form and the range form are fitted by a search over one classification at a time, from every weight at
1.00 and every range from Minimal to Debilitating, until a pass over the seven classifications changes
no parameter. The leave-one-out figures repeat the whole fit, parameters and thresholds, with each
finding left out. A form is a candidate on a set of labels when its leave-one-out exact matches are at
least those of the changed model after the changes and its leave-one-out underestimates are no more
than those of that model.

The command checks four positive controls of the forms before it prints them, and each holds. At a
factor of 1 the scaled-offset form gives the score and the fit of the changed model after the changes
on each set of labels. With every range from Minimal to Debilitating the range form gives the severity
level of that model for each of the 135 findings. With every weight at 1.00 the weight form gives the
score of that model with its classification offsets at zero. Each search ends when a pass changes no
parameter.

Table 49. The classification-first forms on each set of labels.

| Labels | Score | Parameters | Thresholds | Exact | Overestimates | Underestimates | Ordinal loss | Leave-one-out exact | Leave-one-out underestimated | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| Published panel labels, 135 findings | Changed model after the changes | none | 0.1500, 0.3362, 0.4648 | 114 | 21 | 0 | 21 | 112 | 1 | n/a |
| Published panel labels, 135 findings | Scaled-offset form | factor 1 | 0.1500, 0.3362, 0.4648 | 114 | 21 | 0 | 21 | 112 | 1 | candidate |
| Published panel labels, 135 findings | Weight form | Table 51 | 0.1643, 0.3190, 0.4595 | 116 | 19 | 0 | 19 | 110 | 1 | not a candidate |
| Published panel labels, 135 findings | Range form | Table 51 | 0.1500, 0.3362, 0.4648 | 114 | 21 | 0 | 21 | 111 | 2 | not a candidate |
| Panel labels of arm 3, 121 findings | Changed model after the changes | none | 0.0524, 0.2105, 0.2595 | 58 | 63 | 0 | 90 | 54 | 3 | n/a |
| Panel labels of arm 3, 121 findings | Scaled-offset form | factor 8 | 0.0000, 0.2310, 0.4238 | 64 | 57 | 0 | 65 | 61 | 2 | candidate |
| Panel labels of arm 3, 121 findings | Weight form | Table 51 | 0.0732, 0.2429, 0.2911 | 78 | 43 | 0 | 47 | 70 | 5 | not a candidate |
| Panel labels of arm 3, 121 findings | Range form | Table 51 | 0.1929, 0.2381, 0.2548 | 82 | 39 | 0 | 44 | 78 | 3 | candidate |

Table 50. The scaled-offset form at each factor.

| Labels | Factor | Thresholds | Exact | Overestimates | Underestimates | Ordinal loss | Taken by the fit |
|---|---|---|---|---|---|---|---|
| Published panel labels | 1 | 0.1500, 0.3362, 0.4648 | 114 | 21 | 0 | 21 | yes |
| Published panel labels | 2 | 0.0571, 0.2702, 0.4655 | 90 | 45 | 0 | 46 | no |
| Published panel labels | 3 | 0.0000, 0.1786, 0.4657 | 67 | 68 | 0 | 75 | no |
| Published panel labels | 4 | 0.0000, 0.0738, 0.4600 | 57 | 78 | 0 | 91 | no |
| Published panel labels | 6 | 0.0000, 0.0000, 0.4657 | 36 | 99 | 0 | 134 | no |
| Published panel labels | 8 | 0.0000, 0.0000, 0.4624 | 36 | 99 | 0 | 137 | no |
| Panel labels of arm 3 | 1 | 0.0524, 0.2105, 0.2595 | 58 | 63 | 0 | 90 | no |
| Panel labels of arm 3 | 2 | 0.0000, 0.2462, 0.2833 | 61 | 60 | 0 | 71 | no |
| Panel labels of arm 3 | 3 | 0.0000, 0.2443, 0.3089 | 62 | 59 | 0 | 68 | no |
| Panel labels of arm 3 | 4 | 0.0000, 0.2310, 0.3252 | 61 | 60 | 0 | 69 | no |
| Panel labels of arm 3 | 6 | 0.0000, 0.2310, 0.3690 | 63 | 58 | 0 | 66 | no |
| Panel labels of arm 3 | 8 | 0.0000, 0.2310, 0.4238 | 64 | 57 | 0 | 65 | yes |

Table 51. Parameters of the weight form and the range form.

| Classification | Weight, published panel labels | Weight, panel labels of arm 3 | Range, published panel labels | Range, panel labels of arm 3 |
|---|---|---|---|---|
| Boundary Asset | 1.00 | 1.00 | Minimal to Debilitating | Minimal to Debilitating |
| ID, Secrets & Control | 1.25 | 1.25 | Minimal to Debilitating | Minimal to Debilitating |
| Multi-Tenant Federal Data Store | 1.25 | 1.50 | Minimal to Debilitating | Disruptive to Debilitating |
| Single-Tenant Federal Data Store | 1.00 | 1.25 | Minimal to Debilitating | Minimal to Debilitating |
| Fed Processing | 1.00 | 1.00 | Minimal to Debilitating | Minimal to Debilitating |
| Non-Fed Processing | 0.75 | 0.25 | Minimal to Debilitating | Minimal to Minimal |
| Ancillary | 0.75 | 0.50 | Minimal to Debilitating | Narrow to Narrow |
| Passes of the search | 3 | 3 | 1 | 2 |

Table 52 applies the parameters and thresholds fitted to one set of labels to every finding with a
label in the other set.

Table 52. Each score fitted to one set of labels and scored against the other.

| Score | Fitted to | Scored against | Findings | Exact | Overestimates | Underestimates | Ordinal loss |
|---|---|---|---|---|---|---|---|
| Changed model after the changes | Published panel labels | Panel labels of arm 3 | 121 | 57 | 35 | 29 | 69 |
| Scaled-offset form | Published panel labels | Panel labels of arm 3 | 121 | 57 | 35 | 29 | 69 |
| Weight form | Published panel labels | Panel labels of arm 3 | 121 | 57 | 34 | 30 | 68 |
| Range form | Published panel labels | Panel labels of arm 3 | 121 | 57 | 35 | 29 | 69 |
| Changed model after the changes | Panel labels of arm 3 | Published panel labels | 135 | 39 | 96 | 0 | 122 |
| Scaled-offset form | Panel labels of arm 3 | Published panel labels | 135 | 60 | 72 | 3 | 95 |
| Weight form | Panel labels of arm 3 | Published panel labels | 135 | 53 | 69 | 13 | 91 |
| Range form | Panel labels of arm 3 | Published panel labels | 135 | 49 | 68 | 18 | 105 |

The range form fitted to the panel labels of arm 3 holds every Non-Fed Processing finding at Minimal
and every Ancillary finding at Narrow. Scored against the 135 published panel labels, it underestimates
18 findings.

A candidate verdict ranks the forms on labels that informed the model. It does not select a form, and
no constant of the model changes with it. Part B of Study 4 scores each form that Part A reports as a
candidate, on human labels, at the parameters and thresholds fitted to the panel labels of arm 3.

### Limits of Part A

1. Both sets of labels come from prompted AI-model personas, and both informed the model. Part A ranks
   the forms and does not validate one.
2. The panel labels of arm 3 are panel labels of one AI model family and are not an independent
   reference. Fitted to them, the changed model after the changes classifies 58 of the 121 findings
   exactly.
3. The range form fitted to the panel labels of arm 3 underestimates 18 of the 135 published panel
   labels.
4. Analysis 2 leaves out the 19 findings with no CVSS v3.0 or v3.1 vector.
5. On the published panel labels the scaled-offset form takes the factor 1, which is the changed model
   after the changes itself. It is a candidate there because its leave-one-out figures equal those of
   that model.

## Measurement of the CVSS v4.0 Conversion

Section 3.1, Step 1, of the white paper converts a CVSS v4.0 base vector to a CVSS v3.1 base vector by
the rule of Table 6a, and a finding whose only vector is a CVSS v4.0 vector takes the base score of the
converted vector. This section measures the error of the conversion against the CVSS v3.1 vector that
the same source published. The command `go run . conversion`, which the README describes, computes
every figure of this section from the NVD yearly feeds and writes `data/conversion_measurement.json`.
A test of the source repository holds every figure of this section equal to the value that the record
file gives.

The last row of the conversion gives the CVSS v3.1 metrics C, I and A the three values of one system of
the CVSS v4.0 vector. The system is the one with more High values among its three impact metrics. When
the two systems have the same count of High values, it is the one with more Low values, and when both
counts are equal, it is the vulnerable system.

A pair is a CVSS v4.0 vector and a CVSS v3.1 vector that one source published for one CVE, as the NVD
feeds carry them. The pair of a CVE joins the first CVSS v4.0 entry, in the order of its list, that has
a CVSS v3.1 entry of the same source, to the first such CVSS v3.1 entry. A CVSS v4.0 entry counts when
its vector holds the 11 base metrics with values of the CVSS v4.0 specification. A CVSS v3.1 entry
counts when its vector holds the 8 base metrics and the entry states a base score. A CVE gives at most
one pair. The NVD is the source of 1 pair, and `data/conversion_measurement.json` states that count.
The source of each other pair is a source other than the NVD, in practice a CVE Numbering Authority.

The command read the 25 NVD yearly feeds in the 2.0 format, for the years 2002 to 2026, which were
downloaded on 21 December 2026 (UTC). They are the feeds that the backtest read, with the same SHA-256.
Each feed states the timestamp at which the NVD generated it. The timestamps run from
2026-10-21T03:05:24 UTC, the feed of 2005, to 2026-12-21T03:02:38 UTC, the feed of 2024.
`data/conversion_measurement.json` holds the name, the size, the SHA-256 and the timestamp of each feed.

The 35,955 pairs come from 97 sources. The two largest sources supply 30,061 of them (83.6%), and the
other 95 sources supply 5,894. `data/conversion_measurement.json` names the two largest sources. Table
53 compares the base score of the converted vector with the published CVSS v3.1 base score of the same
source. The mean absolute difference is in points of the CVSS v3.1 score. A band is a band of the CVSS
v3.1 qualitative severity rating scale. A pair is in another band when the converted score falls in
another band than the published score, and in a lower band when the converted score falls in a lower
band. Each share is a share of the pairs of its row.

Table 53. The converted vector against the CVSS v3.1 vector of the same source.

| Group | Sources | Pairs | Equal score | Mean absolute difference | Another band | Lower band |
|---|---|---|---|---|---|---|
| Every pair | 97 | 35,955 | 32,765 (91.1%) | 0.113 | 1,587 (4.4%) | 787 (2.2%) |
| Two largest sources | 2 | 30,061 | 28,252 (94.0%) | 0.086 | 1,042 (3.5%) | 524 (1.7%) |
| Other sources | 95 | 5,894 | 4,513 (76.6%) | 0.248 | 545 (9.2%) | 263 (4.5%) |

For each of the 35,955 pairs, the published CVSS v3.1 score equals the base score of the published
CVSS v3.1 vector.

The assumed-vector substitute reads the severity that the source states for its CVSS v4.0 vector and
takes the base score of the assumed vector of that severity (Table 10). The critical assumed vector
rule is not applied, because it reads facts of an asset. Of the 35,955 pairs, 1 states
no such severity, so Table 54 counts 35,954 pairs. The row of the converted vector repeats the
comparison of Table 53 on the same pairs.

Table 54. The assumed-vector substitute beside the conversion, on the same pairs.

| Score | Pairs | Equal score | Mean absolute difference | Another band | Lower band |
|---|---|---|---|---|---|
| Assumed vector | 35,954 | 4,291 (11.9%) | 1.050 | 13,908 (38.7%) | 9,465 (26.3%) |
| Converted vector | 35,954 | 32,764 (91.1%) | 0.113 | 1,587 (4.4%) | 787 (2.2%) |

The feeds do not record how a source derived either vector, so a source that derived one vector from
the other would raise the agreement. The measurement does not show how each source derived its two
vectors.
