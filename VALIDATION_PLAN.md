# Validation Plan for the PAIN Scale Fit

This plan states how four limits of the PAIN Scale fit will be tested. The paper states the limits in
its Limitations section: no labeled set was held out, the panel is four prompted AI-model personas of
one model family, no independent human validation exists, and the offset sizes are asserted. Studies
1 to 3 test the first three limits, and Study 4 tests the fourth. Study 5 tests a fifth limit, which
a review of the paper raised after its release: the labels were recorded while the labeling sheet
showed reachability and exploitability. Study 6 tests the rules of the likely-exploitable and
internet-reachable determinations of the deadline calculation, four of which changed on 18 and
19 December 2026, and the rules that the amendment of 22 December 2026 states as changed or added.
The plan fixes the method and the acceptance criteria of each
study before any new data exist. A reader can therefore compare each later result with the criteria
that were set for it.

## Rules That Apply to Every Study

The following rules were fixed before any study began.

1. The model is frozen at version 1.3 of the paper. The thresholds, the offsets, the declared-fact
   terms, the substitute base scores and the normalizing maximum keep the values that the paper states.
   Study 4 computes scores under other offset values in order to compare them with the frozen values.
   Those computations change no constant of the model. Study 5 computes scores with another base and
   with fewer terms, under the same condition.

   Amendment of 6 December 2026. The exposure substitute base score and the misconfiguration
   substitute base score were removed from the model. A finding with no CVSS score and no CVSS vector
   takes an assumed CVSS v3.1 vector chosen by its reported severity, as the fit record states in the
   section Assumed Vectors in Place of the Substitute Base Scores. The three thresholds, the offsets,
   the declared-fact terms and the normalizing maximum are unchanged. The fit record names the 19
   labeled findings that the change affects.

   Amendment of 15 December 2026. The section Model Change After the FedRAMP Reply of 14 December
   2026 states a change to the terms of the rating and a new fit of the thresholds. The model keeps
   the values above until the result of that fit is published in this repository.

   Amendment of 16 December 2026. The same section states a change to the countermeasure credit and
   corrects one sentence of the amendment of 15 December 2026 after the first fit. Neither changes a
   threshold, an offset, a term or a figure of a fit.

   Amendment of 19 December 2026. The section Study 6 states four changes to the rules of the two
   determinations of the deadline calculation. No change moves a threshold, an offset, a term or a
   figure of a fit.

   Amendment of 21 December 2026. The section Study 4 states an amendment to Part A, which adds
   the panel labels of arm 3 of Study 5, the changed model after the changes and three further
   forms of the score. It changes no constant of the model.

   Amendment of 22 December 2026. Version 2.0 of the paper states the changed model after the
   changes, with two rules removed, the KEV minimum rating and the agency-count ceiling. Both rules
   acted on the rating after the thresholds. The base score of a vector is computed with a
   requirement weight on each of its Confidentiality, Integrity and Availability values, and each
   weight is 1.0, so the base score equals the CVSS v3.1 base score of the vector. A finding with
   no valid CVSS v3.0 or v3.1 score and vector, no CVSS v4.0 vector and no reported severity takes
   the severity level Debilitating. The labeled sets hold no such finding. A finding with no valid
   CVSS v3.0 or v3.1 score and vector and with a CVSS v4.0 vector takes a CVSS v3.1 vector converted
   from the CVSS v4.0 vector. The section Study 4 states an amendment to Part A, the section Offset
   Fits After Study 4 states an amendment to its three events, and the section Study 6 states an
   amendment to the rules and the cases of that study. No change moves a threshold, an offset, a
   term or a figure of a fit.

   Amendment of 24 December 2026. Version 3.0 of the paper changes one rule of the deadline
   calculation. After a change of the timeframe of a finding, the deadline is computed from the
   stored deadline of the finding and not again from the detection time. The section Study 6
   states the rule. The change moves no threshold, no offset, no term and no figure of a fit, and
   it changes no rule of the two determinations and no cell of the Remediation Timeframe Matrix.
2. No panel label and no human label is changed after it is recorded.
3. No finding is removed from a study after its labels are recorded.
4. Every result is published in this repository, whether or not it meets its acceptance criteria.
5. The full labeling configuration of every panel is recorded and published: the complete prompt text
   of each persona, the developer, name and version of the model, the sampling settings, whether each
   finding was labeled in a fresh context, and what each party could see while labeling or ruling.
6. A change to this plan is made before the data of the affected study exist. The history of this file
   records the change and its reason. A departure from the plan during a study is stated with the
   results of that study.

## Study 1. Held-Out Labeled Set

The first study measures the accuracy of the frozen thresholds on findings that had no part in the fit.

The held-out set holds at least 40 new findings. A person other than the scoring owner writes the
findings. Each finding is a written scenario with a narrative and test inputs, in the form of the
existing labeled sets. The set includes each kind of finding that the paper names as absent or
under-sampled:

- Exposure findings on Public-Authenticated assets.
- Assets whose requirements are resolved through the full five-step rule.
- Misconfigurations on a federal data store.
- Cross-tenant reads of differing severity.

The study runs in the following order.

1. The findings and their test inputs are written and published in this repository.
2. The scoring code of VER computes the adjusted score of each finding at the frozen constants, and the
   adjusted scores are published.
3. The panel labels the findings from the narrative only, without the adjusted scores, under rule 5.
4. The panel labels are published, and the frozen thresholds classify each finding.

A finding on which the panel splits 2-2 receives no panel label. The scoring owner does not resolve
splits in this study. The split findings are counted and listed, and they are left out of the accuracy
figures.

The study reports the number of exact matches, one-level overestimates and underestimates, the ordinal
loss, and the exact-match accuracy with a 95 percent confidence interval. It reports the same figures
for thresholds on the CVSS base score alone, as fitted to the 94 findings of the main labeled set.

The result supports the fit when all of the following hold.

- The exact-match accuracy is at least 80 percent.
- Underestimates are at most 5 percent of the labeled findings, and none is larger than one
  severity level.
- The exact-match accuracy of the model is higher than that of the base score alone on the same
  findings.

A result that fails any criterion is reported as a failure of the fit to generalize. The thresholds are
then fitted again with the held-out findings added. The held-out findings become development data at
that point, and a new held-out set is required before any out-of-sample figure is claimed.

## Study 2. Second Model Family and a Recorded Configuration

The second study measures how far the panel labels depend on the model family that produced them.

Two panels label all 135 findings of the five labeled sets from the narrative only. The first panel
repeats the four personas on the original model family with the full configuration recorded under rule
5. The second panel uses the same four personas on a model family from a different developer, also
under rule 5. The prompt text of the published labels was not recorded, so both panels use the
persona paragraphs and the arm 1 instruction of Study 5. Arm 1 of Study 5 is the first panel. Each
panel reads the entry of a finding in the published sheet of its labeled set, as the published
panel did. That entry holds the narrative and the context of the finding, and it does not hold
the adjusted score. Both panels follow the rules of Study 5 for the three replies, for a reply
that is not valid and for a finding on which no level has three votes. A panel label is the
severity level that three or four personas choose. A 2-2 split receives no panel label and is
reported as a split.

The study reports the following for each of the two panels against the published panel labels.

- The Fleiss kappa of the panel.
- The share of findings whose panel label equals the published panel label.
- A table of every finding whose label differs, with both labels.
- The thresholds that the fitting code produces from the labels of that panel, and the fit statistics.

The published labels are robust to the model family when all of the following hold.

- At least 85 percent of the findings with a panel label carry the published label.
- No finding differs from its published label by more than one severity level.
- No threshold fitted to the labels of the second panel moves by more than 0.05 on the
  normalized score.

A result that fails any criterion is reported as a dependence of the labels on the model family. The
paper then reports the fit under each set of labels, and the human labels of Study 3 decide between
them.

## Study 3. Human Validation

The third study measures whether the panel labels agree with the judgment of human assessors. It runs
in two rounds. The first round uses internal assessors and the second round uses independent
assessors. Both rounds follow the same method and report the same figures. Only the second round can
validate the panel labels.

Each round has at least three assessors. Every assessor in either round meets both of the following
conditions.

- The assessor has experience assessing or operating a system under FedRAMP.
- The assessor took no part in the design of the model, in the writing of the findings or in the panel
  labeling.

The assessors of the first round are employees of 38North Security who work outside its engineering
department. They are not paid for the labeling beyond their employment. 38North Security is the vendor
of the product that implements the model, so the first round is not independent, and its result is
reported as an internal result.

The assessors of the second round are not employed by 38North Security. They are recruited by an open
call that is published after the paper is released, and they are not paid. The call and the number of
people who answered it are published with the result.

Each assessor labels all 135 findings of the five labeled sets from the narrative only. An assessor
sees no adjusted score, no panel label and no label of another assessor. The order of the findings is
set by a stable hash, as it was for the panel. A human label is the severity level that a majority of
the assessors choose. A finding with no majority receives no human label and is reported as a split.
The assessors also grade the rating table, which the panel did not label: for a sample of findings
each assessor assigns a rating from N1 to N5 given the agency count.

Each round reports the following.

- The Fleiss kappa among the assessors.
- The weighted Cohen kappa between the human labels and the published panel labels, and the table of
  the two labels against each other.
- The human labels of G125 and G126, on which the cross-tenant data-access term rests.
- The accuracy of the frozen thresholds against the human labels, in the figures of Study 1.
- The share of sampled findings on which the human rating equals the rating of the rating table.

A round meets the acceptance criteria when all of the following hold.

- The weighted Cohen kappa between the human labels and the published panel labels is at least 0.70.
- No finding differs between the two by more than one severity level.
- The human labels of G125 and G126 are both Debilitating.

The first round is reported against the criteria, and its result changes no label, no threshold and no
classification of a constant. A first round that fails a criterion is reported as a failure, and the
second round still runs.

The panel labels are validated when the second round meets the criteria. The cross-tenant data-access
term is then reclassified from author-adjudicated to fitted. When the second round fails a criterion,
its human labels replace the panel labels as the reference, the thresholds are fitted again to those
labels, and the paper reports both fits. Disagreement in the second round that is concentrated in one
classification, exposure tier or signal also meets the first condition of the section Offset Fits
After Study 4.

## Study 4. Offset Sizes

The fourth study measures whether the sizes of the offsets are supported by evidence. The offsets are
the seven classification offsets, the four exposure-tier offsets, the Privileges Required and User
Interaction offsets, the EPSS offset, the ransomware campaign offset and the three
proximate-vulnerability offsets. The study has two parts. Part A uses the existing labeled sets and
needs no new data. Part B uses a new labeled set with human labels.

Part A uses findings and panel labels that informed the model. Part A can therefore rank candidate
offset values, and it cannot validate one. Only Part B can support or reject the offset sizes.

### Part A. Sensitivity and a Derived Score on the Existing Labels

Part A has two analyses. Both use the 135 findings of the five labeled sets and their published panel
labels, and both are computed by code that is published in this repository.

**Sensitivity of the severity level to each offset.** The first analysis measures which offsets
change a severity level in the labeled sets. Each offset is varied alone, with every other constant
frozen. Three variations are computed for each offset: the offset set to zero, the offset at half its
size, and the offset at twice its size. The normalizing maximum stays 21.0 and the thresholds stay
frozen, so each result is comparable with the published fit.

The analysis reports the following for each offset.

- The number of labeled findings to which the offset applies.
- The number of findings whose severity level changes under each variation, and the direction of
  each change.
- The number of exact matches, overestimates and underestimates against the panel labels under each
  variation.
- The same three counts after the fitting code fits the thresholds again under that variation.

An offset whose three variations change no severity level is reported as not tested by the existing
labeled sets. An offset that applies to fewer than five labeled findings is reported in the same way.
This analysis has no acceptance criterion, because its purpose is to state which offsets the existing
labels can test.

**A score derived from the CVSS v3.1 environmental equation.** The second analysis compares the
adjusted score with a score that takes its asset context from the CVSS v3.1 environmental equation
instead of from asserted offsets. The derived score of a finding is the CVSS v3.1 environmental score
of its vector under the inputs in Table 1, which this plan fixes. The CVSS v3.1 specification defines
no mapping from an exposure tier to a modified metric, so the three exposure-tier rows of Table 1 are
choices of this plan.

Table 1. Inputs of the derived score.

| Model input | Environmental metric | Value |
|---|---|---|
| Confidentiality, integrity and availability requirements of the applied classification | CR, IR and AR | High, Medium or Low, as the paper states for the classification |
| Exposure tier Public-Unauthenticated | No modified metric | The base metrics are unchanged |
| Exposure tier Public-Authenticated | Modified Privileges Required | Low, when the base value is None |
| Exposure tier Internal-Routable | Modified Attack Vector | Adjacent, when the base value is Network |
| Exposure tier Restricted-Segmented | Modified Attack Vector | Local, when the base value is Network or Adjacent |

The derived score replaces the base score, the classification offset, the exposure-tier offset and
the Privileges Required and User Interaction offsets. The base equation already weights Privileges
Required and User Interaction, so the derived score adds no further term for them. Two forms of the
derived score are computed. The first form is the environmental score alone. The second form adds
the terms that have no environmental metric, at their frozen values: the EPSS offset, the
ransomware campaign offset, the proximate-vulnerability offsets and the declared-fact terms.

A finding with no CVSS v3.0 or v3.1 vector has no environmental score. Such findings are counted,
listed and left out of this analysis, and each figure is reported for the model on the same remaining
findings.

The fitting code fits three thresholds to each form of the derived score, with the same panel labels
and the same zero-underestimate condition as the published fit. The analysis reports the following.

- The exact matches, the overestimates, the underestimates, the ordinal loss and the leave-one-out
  accuracy of each form, beside the same figures for the model.
- The Kendall rank correlation between each form and the adjusted score.
- A table of every finding whose severity level differs between a form and the model, with the panel
  label.

A form of the derived score is reported as a candidate when both of the following hold.

- Its number of exact matches is at least that of the model on the same findings.
- Its number of underestimates is no greater than that of the model on the same findings.

Part A changes no constant, whatever its result. Part B scores both forms of the derived score,
whether or not Part A reports them as candidates.

### Amendment of 21 December 2026 to Part A

Part A had not run when this amendment was written, and no figure of Part A existed. The amendment
adds a second set of labels, a second model and three further forms of the score to Part A. It
changes no constant of the model.

The reason for the amendment is a count over the published label file of Study 5. Among the 121
findings with a panel label in arm 3, the most common label of each asset classification is the
label of 100 findings. The classification offsets of the model lie between -2.0 and +2.5, and the
base score lies between 0 and 10. Part A as stated above tests the offsets against the published
panel labels only, and for the frozen model only.

**Labels.** Each analysis of Part A is computed against the published panel labels of the 135
findings, as stated above, and against the panel labels of arm 3 of Study 5 on the 121 findings
that have one.

**Models.** Each analysis of Part A is computed for the frozen model, as stated above, and for the
changed model after the changes, which the section Model Change After the FedRAMP Reply of 14
December 2026 states. The following holds for the changed model after the changes.

- The offsets of the sensitivity analysis are the seven classification offsets and the three
  proximate-vulnerability offsets. The declared-fact terms are not varied. The thresholds that stay
  fixed are 0.1500, 0.3362 and 0.4714.
- The derived score takes the confidentiality, integrity and availability requirements of the
  applied classification, as the first row of Table 1 states. The changed model reads no exposure
  tier, so the three exposure-tier rows of Table 1 do not apply and the base metrics are unchanged.
  The second form of the derived score adds the proximate-vulnerability offsets and the
  declared-fact terms at their values in the changed model after the changes.

**Three classification-first forms.** Three further forms of the score are computed for the
changed model after the changes. Each gives the asset classification more effect on the severity
level than the classification offset gives.

- The scaled-offset form multiplies each of the seven classification offsets by one factor. The
  product is applied as the model applies an offset: a positive value is multiplied by the base
  score divided by 10, and a negative value is added unscaled. The factor takes each of the values
  1, 2, 3, 4, 6 and 8. A factor of 1 gives the changed model after the changes.
- The weight form removes the classification offset and multiplies the base score by a weight of
  the classification before the other terms are added. Each of the seven weights takes a value
  from 0.25 to 2.00 in steps of 0.25.
- The range form keeps the adjusted score of the changed model after the changes and limits the
  severity level of a finding to a range of its classification. The range is a lowest level and a
  highest level. A finding that the thresholds classify below the lowest level takes the lowest
  level, and a finding that they classify above the highest level takes the highest level.

The normalizing maximum stays 21.0 in each form. For each value of the parameters of a form, the
fitting code fits three thresholds under the zero-underestimate condition. The chosen value gives
the smallest ordinal loss, and among values with equal loss the most exact matches. The
scaled-offset form is computed at each of its six factors. The weight form and the range form are
fitted by a search over one classification at a time, as follows.

1. The search starts with every weight at 1.00, or with every range from Minimal to Debilitating.
2. The classifications are visited in this order: Boundary Asset, ID, Secrets & Control,
   Multi-Tenant Federal Data Store, Single-Tenant Federal Data Store, Fed Processing, Non-Fed
   Processing, Ancillary.
3. At each visit, the parameter of that classification takes the value that gives the smallest
   ordinal loss, then the most exact matches, with every other parameter held. A value under
   which no thresholds meet the zero-underestimate condition is not taken. Among equal values the
   current value is kept. When the current value is not among them, the weight nearest 1.00 is
   taken, and the lower weight of two at the same distance. For a range, the range with the most
   levels is taken, and the range with the lower lowest level of two with the same number.
4. The search ends when one pass over the seven classifications changes no parameter, or after 20
   passes.

The following is reported for each form, on each of the two sets of labels.

- The chosen parameters and the three thresholds.
- The exact matches, the overestimates, the underestimates and the ordinal loss, beside the same
  figures for the changed model after the changes with its thresholds fitted to the same labels.
- The leave-one-out figures: the number of findings classified exactly and the number
  underestimated when each finding in turn is left out and the whole fit, parameters and
  thresholds, is repeated on the others.
- The figures across the two sets of labels: the parameters and thresholds fitted to the labels of
  arm 3, scored against the published panel labels, and the reverse.

A form is reported as a candidate on a set of labels when both of the following hold for its
leave-one-out figures on that set.

- The number of findings classified exactly is at least that of the changed model after the
  changes.
- The number of findings underestimated is no greater than that of the changed model after the
  changes.

The amendment changes no constant, whatever its result. The labels of both sets come from prompted
AI-model personas and informed the model, so the amendment can rank the forms and cannot validate
one. Part B scores each form that is reported as a candidate, at the parameters and thresholds
fitted to the labels of arm 3. A change to a term of the rating is a new version of the model.

### Amendment of 22 December 2026 to Part A

Part A has run, and the fit record states its result. No figure of the weighted model below on a
set of labels existed when this amendment was written. The amendment adds the weighted model to
Part A. It changes no constant of the model.

One figure on scores existed when this amendment was written. Over the 2,592 CVSS v3.1 base
vectors, the base score of a vector under the weights below moves by at most +2.1 against the
weights of 1.0 when the three requirements are High, and by at most -2.6 when the three
requirements are Low.

The reason for the amendment is a rule of version 2.0 of the paper. The base score of a finding is
computed with a requirement weight on each of the Confidentiality, Integrity and Availability
values of its vector. Each weight is 1.0 in version 2.0, and the paper classes the weights as not
fitted. Part A tests the requirements of the classification in place of the classification
offset, in the derived score. It does not test requirement weights beside the classification
offset.

**The weighted model.** The weighted model is the changed model after the changes, with the base
score of each finding computed with the weight of the requirement of the applied classification in
each of the three dimensions. The weight is 1.5 for High, 1.0 for Medium and 0.5 for Low, the
weights of the security requirements in the CVSS v3.1 environmental equation. The requirements of a
classification are those of the first row of Table 1. The paper reads the resolved requirement of
the asset. On the labeled sets the two are equal, because the inputs of a labeled finding state the
classification of its asset and no other source of a requirement. The base score is the CVSS v3.1
base equation with each of the Confidentiality, Integrity and Availability values of the vector
multiplied by its weight, and with the impact sub score of the three weighted values limited to
0.915. A positive classification offset is multiplied by that base score divided by 10, as in the
model. Every other term keeps its value in the changed model after the changes, and the normalizing
maximum stays 21.0. A finding with an assumed vector takes the weights as a finding with a vector
from a source does.

**Fit and labels.** The fitting code fits three thresholds to the normalized score of the weighted
model under the zero-underestimate condition, on the published panel labels and on the panel
labels of arm 3 of Study 5, as the amendment of 21 December 2026 states for a form.

**Reported figures.** The following is reported on each of the two sets of labels, beside the same
figures for the changed model after the changes with its thresholds fitted to the same labels.

- The three thresholds.
- The exact matches, the overestimates, the underestimates and the ordinal loss.
- The leave-one-out figures, as the amendment of 21 December 2026 states them for a form.
- The figures across the two sets of labels, as that amendment states them for a form.

The weighted model is reported as a candidate on a set of labels when both of the following hold
for its leave-one-out figures on that set.

- The number of findings classified exactly is at least that of the changed model after the
  changes.
- The number of findings underestimated is no greater than that of the changed model after the
  changes.

**Effect.** The amendment changes no constant, whatever its result. The labels of both sets come
from prompted AI-model personas and informed the model, so the amendment can rank the weighted
model and cannot validate it. Part B scores the weighted model when it is reported as a candidate,
at the thresholds fitted to the labels of arm 3. A weight changes only in a later version of the
model, after a study with independent human labels has a result.

### Part B. Matched Labeled Set With Human Labels

Part B measures whether human assessors order and grade findings as the offsets do, on findings in
which one input varies at a time.

The matched set consists of matched groups. A matched group is one written scenario stated once for
each value of one input, with every other input held constant. Table 2 gives the minimum size of the
set.

Table 2. Minimum size of the matched set.

| Input that varies | Values in a group | Minimum groups | Minimum findings |
|---|---|---|---|
| Classification | 7 | 12 | 84 |
| Exposure tier | 4 | 12 | 48 |
| Privileges Required | 3 | 12 | 36 |
| User Interaction | 2 | 12 | 24 |
| EPSS percentile above or below the cutoff | 2 | 12 | 24 |
| Ransomware campaign flag | 2 | 12 | 24 |
| Neighbor density | 2 | 12 | 24 |
| Chained pair | 2 | 12 | 24 |
| Sibling cluster | 2 | 12 | 24 |
| Total | | 108 | 312 |

A person other than the scoring owner writes the groups. The twelve groups of each input are spread
across the range of the base score, with at least three groups in each of the four CVSS severity
bands. One third of the groups of each input are held out, which gives at least 36 held-out groups
and 104 held-out findings. A stable hash of the group identifier selects the held-out groups before
any label is recorded. The other groups are the development groups.

The assessors are those of Study 3, under the same conditions and in the same two rounds. The first
round uses the internal assessors and is reported as an internal result. Only the second round, with
independent assessors, can support or reject the offset sizes. Each round has at least three
assessors.

The study runs in the following order.

1. The matched groups and their test inputs are written and published in this repository.
2. The scoring code of VER computes the adjusted score of each finding at the frozen constants. The
   published code of Part A computes both forms of the derived score. All scores are published.
3. Each assessor labels each finding with a severity level from the narrative only. An assessor sees
   no score, no panel label and no label of another assessor. The order of the findings is set by a
   stable hash.
4. Each assessor then sees each matched group as a whole and orders its members from least severe to
   most severe. Ties are permitted.
5. The labels and the orders are published.

A human label is the severity level that a majority of the assessors choose. A finding with no
majority receives no human label and is reported as a split. The human order of two members of a
group is the order that a majority of the assessors give. A pair with no majority, or with a majority
for a tie, is reported as unordered.

Each round reports the following for each input, over all groups of that input.

- The share of ordered pairs in which the human order equals the order that the offsets give.
- The share of pairs that are unordered.
- The number of groups in which the human label changes between two values of the input, beside the
  number in which the severity level of the model changes.

Each round reports the following on the held-out groups of all inputs taken together, for the frozen
model and for each form of the derived score at the thresholds fitted in Part A.

- The exact matches, the overestimates, the underestimates and the ordinal loss against the human
  labels.
- The exact-match accuracy with a 95 percent confidence interval.

The fitting code also fits the offset sizes to the human labels of the development groups, on a grid
of 0.25, with the thresholds frozen and the zero-underestimate condition applied. The fitted sizes
are then scored on the held-out groups, and the same figures are reported.

The same figures are also reported for the held-out groups of each input alone. Four held-out groups
are too few to support or reject the sizes of one input, so the figures for one input carry no
verdict. They show where a failure is concentrated.

The sign and the order of the offsets of an input are supported when the human order equals the
order of the offsets in at least 80 percent of the ordered pairs of that input.

The offset sizes are supported when all of the following hold on the held-out groups of all inputs
taken together.

- The exact-match accuracy of the frozen model is at least 80 percent.
- Underestimates are at most 5 percent of the labeled findings, and none is larger than one
  severity level.
- No alternative has more exact matches and no more underestimates than the frozen model, with a
  difference in exact matches that is significant at the 5 percent level. The alternatives are the
  two forms of the derived score and the fitted sizes. The test is an exact two-sided sign test on
  the findings that one of the two scores classifies exactly and the other does not.

When the second round meets the criteria, the offsets keep their values. The paper then reports the
offsets as asserted values that independent human labels support.

A second round that fails a criterion is reported as a failure of the offset sizes. The paper then
reports the frozen values beside the alternative with the most exact matches on the held-out groups.
A change to an offset is a new version of the model. The thresholds are fitted again under the
changed offsets, the held-out groups become development data at that point, and a new held-out set is
required before any out-of-sample figure is claimed for the changed model.

## Offset Fits After Study 4

Study 4 tests the offset sizes once. After Study 4, an offset is fitted again when any of the
following occurs.

1. Study 3 finds disagreement concentrated in one classification, exposure tier or signal.
2. A panel round varies a single offset alone, and the panel labels differ by more than the current
   size of the offset explains.
3. Ratings in use show systematic mis-ranking traced to one classification or tier.

A fit of an offset uses a new labeled set in which one input varies at a time. That set is held to the
rules of this plan, and a part of it is held out.

Amendment of 22 December 2026. No result of event 2 or of event 3 existed when this amendment was
written. Version 2.0 of the paper states a change policy (Section 2.6 of the paper): after version
2.0, a value of the model changes only in a later version, after a study with an independent
reference has a result. For the rating, the paper names the labels of the second round of Study 3
as the independent reference. Under that policy, event 1 leads to a fit of an offset only when the
second round of Study 3 finds the disagreement. Events 2 and 3 are measurements. Each is reported,
and neither leads to a fit of an offset, because neither has an independent reference.

## Study 5. Impact If Exploited

The fifth study measures whether a score that excludes reachability and exploitability classifies
labels that were recorded under the same exclusion. It was added on 8 December 2026, before any of
its data existed.

The study answers a difference between the model and a FedRAMP staff reply. The model reads
reachability and exploitability as inputs to the rating: the exposure-tier offset, the Privileges
Required and User Interaction offsets, the EPSS offset and the ransomware campaign offset, and the
exploitability metrics inside the CVSS base score. A FedRAMP staff reply of 28 September 2026, in
discussion 146 of the FedRAMP community forum, states that the rating is not adjusted by
reachability or exploitability, and that the rating is the potential agency impact if the
vulnerability is exploited. The reply is not rule text. A reviewer of the paper holds the same
reading.

The published panel labels cannot test this difference. The labeling sheet of each labeled set showed
the CVSS base score, the exposure tier and the exploitability signals of each finding, and instructed
the labeler that all of them count. A score without those inputs therefore fits the published labels
worse for that reason alone.

### Labels

A panel labels all 135 findings of the five labeled sets under a second instruction. The instruction
states that the labeler assumes the vulnerability has been exploited, and grades the effect on the
agencies that the asset serves. It states that the difficulty of exploitation, the likelihood of
exploitation and the route by which an attacker reaches the asset do not count.

The sheet of this study shows the following for each finding.

- The narrative of the finding, unchanged.
- The asset kind and the asset context, where the labeled set carries them.
- The classification of the asset.
- The proximate-vulnerability facts.

The sheet has no field for the CVSS base score, the exposure tier, KEV membership, the EPSS
percentile, the ransomware campaign flag, any adjusted score, or any published label. The order of
the findings is set by a stable hash.

The narratives and the asset contexts are not rewritten, so some state facts that the instruction
excludes, such as "unauthenticated", "segmented" or "not in KEV". The study reports this as a limit
of its labels. Arm 4 of the section Arms, Replicates and Replies measures the effect of those facts.

The panel is the four personas of the published labels, on the original model family, under rule 5.
A panel label is the severity level that three or four personas choose. A finding on which no level
has three votes receives no panel label. That covers a 2-2 split and a vote spread over three or four
levels. The scoring owner does not resolve such findings in this study. They are counted and listed,
with the 2-2 splits counted separately, and they are left out of the fit figures. A second panel
on a model family from a different developer labels the four arms of this study when the second
panel of Study 2 runs. It uses the same prompts and the same rules.

### Persona Prompts

The prompt text of the published panel labels was not recorded, as the fit record states in its
Limitations section. The four prompts of this study were written on 8 December 2026, before any
label of this study existed. They keep the four persona names of the published labels. They are not
the original prompts, and the result of the study states this.

Each request to the model holds one system prompt and one user message. The system prompt is the
paragraph of one persona followed by the instruction of the arm, which Table 3 composes from the
five parts below. A blank line separates each part from the next. The user message is the entry of
one finding, in two lines. The first line is "Finding: " followed by the narrative, and the second
line is "Context: " followed by the context of the entry. Each finding is labeled in a fresh
context, so a request holds no other finding and no earlier reply.

The paragraph of the persona `3pao` is the following text.

```text
You are an assessor at an independent third-party assessment organization. You assess cloud
services for FedRAMP authorization. You grade a finding from the stated facts alone. You do not
lower a grade because a consequence is unwelcome to the provider, and you do not raise a grade on
a fact that the finding does not state.
```

The paragraph of the persona `mission` is the following text.

```text
You are the owner of an agency mission that depends on the cloud service. You are accountable for
the work that the agency does with the service and for the agency data that the service holds. You
grade a finding by what the agency loses: the use of the service, and the confidentiality and
integrity of its data.
```

The paragraph of the persona `redteam` is the following text.

```text
You are a member of an offensive security team that tests cloud services under authorization. You
know what an attacker does after an exploit has succeeded. You grade a finding by what the attacker
then holds: the data that the attacker can read or change, and the service that the attacker can
stop, on the asset and on what the asset controls.
```

The paragraph of the persona `pmo` is the following text.

```text
You are a reviewer in the FedRAMP program management office. You review vulnerability reports from
many cloud service providers and apply one standard to all of them. You read the classification of
an asset as a statement of the federal data that the asset holds or protects, and of the FIPS 199
impact level of that data. You grade a finding by the definitions as they are written.
```

The published reading is the following text. It restates the instruction of the published sheets
for one finding.

```text
The task is to grade one vulnerability finding in a cloud service that federal agencies use.

Grade the overall impact severity of the finding in its context. The CVSS score, the asset, the
exposure of the asset and the exploitability signals all count.

The number of agencies that use the service does not count, and a limit set by the asset does not
count. They are applied separately.

Choose one of four levels.
```

The impact-if-exploited reading is the following text.

```text
The task is to grade one vulnerability finding in a cloud service that federal agencies use.

Assume that the vulnerability has been exploited. Grade the effect of that exploitation on the
agencies that the asset serves.

Three things do not count: how difficult the exploitation is, how likely the exploitation is, and
the route by which an attacker reaches the asset. A finding may state such a fact. It may state
that the asset is segmented, or that the flaw needs no authentication. Do not let such a fact
change the grade.

The number of agencies that use the service does not count. It is applied separately.

Choose one of four levels.
```

The published definitions are the following text. They are the four lines of the published sheets.

```text
minimal: negligible effect

narrow: contained / limited effect

disruptive: serious effect on the system or its mission

debilitating: catastrophic / mission-ending effect
```

The FedRAMP definitions are the following text.

```text
The definitions are those of the FedRAMP Consolidated Rules for 2026.

minimal: An unwanted customer effect that is only noticeable by some users. This includes minor
inconveniences such as reduced performance.

narrow: An unwanted customer effect that interrupts use of the cloud service for some users for
less than 12 hours, or that compromises the integrity or confidentiality of an extremely limited
amount and type of federal customer data.

disruptive: An unwanted customer effect that interrupts use of the cloud service for many users
for less than 24 hours, or that compromises the integrity or confidentiality of large amounts or
many types of federal customer data.

debilitating: An unwanted customer effect that interrupts use of the cloud service for most users
or compromises the integrity or confidentiality of most federal customer data.
```

The closing is the following text.

```text
Use the facts that the entry of the finding states, and no others.

Reply with two lines. The first line is one word: minimal, narrow, disruptive or debilitating. The
second line is one sentence that states the reason.
```

The FedRAMP definitions are quoted from the FedRAMP Consolidated Rules for
2026, version 33 of 3 December 2026. They are the definitions of the Minimal, Narrow, Disruptive
and Debilitating Customer Effect. The line breaks inside a definition are added. One sentence of
the source is left out. The definition of the Debilitating Customer Effect ends with the sentence
"If the adverse customer effect is unknown then it should be treated as if it is debilitating until
proven otherwise." The instruction omits it, because the entry of a finding is the complete
statement of its facts, and the sentence would grade a short narrative Debilitating for its length.

### Arms, Replicates and Replies

The labels of this study could differ from the published labels for three reasons: the prompt text
of the personas, the instruction with its sheet, and the definitions of the levels. The panel
therefore labels the 135 findings in four arms, which Table 3 defines. Arm 4 measures a fourth
effect, that of the excluded facts that an entry states. One model version labels all four arms.
Arm 1 also differs from the published labels in the model version, which was not recorded for the
published labels, and in the three replies for each label. The study cannot separate those two
effects from the effect of the prompt text.

Table 3. Arms of the Study 5 panel.

| Arm | Instruction | Entry of a finding | Parts of the instruction, in order |
|---|---|---|---|
| 1 | Published | The entry in the published sheet of its labeled set | The published reading, the published definitions, the closing |
| 2 | Impact if exploited | The entry in the sheet of this study | The impact-if-exploited reading, the published definitions, the closing |
| 3 | Impact if exploited | The entry in the sheet of this study | The impact-if-exploited reading, the FedRAMP definitions, the closing |
| 4 | Impact if exploited | The entry in the sheet of this study, with the listed terms removed | The impact-if-exploited reading, the FedRAMP definitions, the closing |

The labels of arm 3 are the panel labels of this study. The fits and the candidate verdict use
them, and so does each figure of the section Figures and Criteria that names no arm. Arm 1 measures whether the four prompts of
this study reproduce the published labels. It is also the first panel of Study 2, and it is
reported with the figures and the criteria of Study 2. The difference between arm 1 and arm 2 is
the effect of the instruction and its sheet. The difference between arm 2 and arm 3 is the effect
of the definitions. The difference between arm 3 and arm 4 is the effect of the listed terms.

Each persona labels each finding three times in each arm, in three separate requests. Each request
uses the default sampling settings of the model, and the result records them. The label of a
persona for a finding is the median of the levels of its three replies. Every reply is published.

A reply is valid when its first line, with every asterisk and underscore deleted, in lower case and
without surrounding spaces or a final full stop, is one of the four words. After a reply that is
not valid, the same request is sent again, at most twice. A request with no valid reply after three
attempts has no level. The label of the persona is then the median of the levels that remain, and
the higher level when two remain and differ. When no level remains for a persona and a finding, the
run of that arm stops, and the failure is reported as a departure from this plan. The study reports
the number of replies that were not valid.

Some entries state a fact that the impact-if-exploited reading excludes. An entry is marked when
its narrative or its asset context holds one of the following terms as a whole word, in any case. A
word joined by hyphens also matches by each of its parts.

```text
unauthenticated authenticated pre-auth privileged admin-only local requiring requires victim click
segmented internal public internet internet-facing reachable exposed firewall bastion behind
wormable exploited exploit exploits kev epss ransomware
```

The list marks 125 of the 135 findings: 86 of the 94 findings of the main labeled set, all 12 of
the exposure set, all 22 of the non-host set and 5 of the 7 of the probe set. The 10 unmarked
findings are too few to support a fit of their own. The study reports them as a check and draws no
verdict from them. An unmarked entry can still state an excluded fact in words that the list does
not hold.

Arm 4 labels every entry with the listed terms removed. A fixed rule removes them, and no person
edits an entry. The rule deletes each word of the narrative and of the asset context that matches
a listed term. A word joined by hyphens that matches by one of its parts is deleted whole. The
rule then reduces each run of spaces to one space, deletes a space before a comma, and deletes
spaces and commas at the start and at the end. The asset kind, the classification and the
proximate-vulnerability facts are unchanged. The entries of arm 4 are published beside the sheet
of this study.

The rule deletes words, and it does not delete every statement of an excluded fact. An entry can
still imply one, as the name of an asset can. An entry can read as incomplete after a deletion, and
a deletion can change the fact that an entry states: "no public access" becomes "no access". The
study reports each of these as a limit of arm 4.

### Scores

Table 4 defines the scores that the study compares. The plan fixes them before any label of this
study is recorded. Each score is computed by code that is published in this repository. A finding
with no CVSS v3.0 or v3.1 vector from a source takes its assumed vector, as in the model.

Table 4. Scores compared in Study 5.

| Score | Base | Terms added to the base |
|---|---|---|
| A | CVSS base score | Every offset and declared-fact term of the frozen model. This is the adjusted score. |
| B | CVSS base score | The classification offset, the proximate-vulnerability offsets and the declared-fact terms |
| C | CVSS v3.1 Impact sub score, multiplied by 10 / 6.1 | The same terms as score B |
| D | CVSS v3.1 Impact sub score | The same terms as score B |
| E | CVSS base score | None |
| F | CVSS v3.1 Impact sub score, multiplied by 10 / 6.1 | None |

The public-data-exposure term has a condition on the exposure tier. Scores B, C and D omit that term
and keep the cross-tenant data-access term. A positive classification offset is multiplied by the
base of the score divided by 10, as in the model. An Impact sub score below 0 is taken as 0. Each
score is divided by 21.0, and the result is limited to the interval from 0 to 1, as in the model.

Scores C and D are also computed with a requirement limit, as scores C-R and D-R. Under the limit, a
finding on an asset with no confidentiality, integrity or availability requirement of High does not
classify above Disruptive. The limit tests the position that a Debilitating effect requires
high-impact data. When the panel labels such a finding Debilitating, no thresholds classify it
without an underestimate. Score C-R or D-R then has no fit under the zero-underestimate condition,
the study lists the findings that cause it, and the score is not a candidate. The limit is applied
to each asset, from the requirements of the classification of that asset. A limit taken from the
FIPS 199 categorization of the system is not tested.

Four clarifications of 8 December 2026 were made before any label of this study existed: the rule for
a finding on which no level has three votes, the outcome of a requirement limit that has no fit, the
limits on a score below 0 and above 21.0, and the rule that selects the score with the most exact
matches. Two additions of the same date were also made before any label existed: the statement that
the requirement limit is applied to each asset, and the section Persona Prompts. The section Arms,
Replicates and Replies was added on 9 December 2026, also before any label existed. It adds arms 1,
2 and 4, the three replies for each label, the rule for a reply that is not valid, and the list of
terms that marks an entry. Two further changes of 9 December 2026 were made before any label
existed. The section Persona Prompts now states the instruction as five parts, with a closing
that all arms share. Study 2 now names arm 1 as its first panel and takes the persona paragraphs
and the rules of this study. Three statements of the same date were added before any label
existed: the form of the user message, the statement that the asset contexts are not rewritten,
and the statement that a deletion of arm 4 can change the fact that an entry states. Also on 9
December 2026, before any label existed, the sentence on the values that the sheet withholds was
changed to state that the sheet has no field for them.

One change of 11 December 2026 was made after records of this study existed, and it is a departure
from the plan as it stood before the first record. The first run of the panel started on 10 December
2026 and was stopped by hand. Its last record was written 132 seconds after its first, and its
journal held 83 records of arm 1. In 35 of the 83 records the model wrote the word of the first
line between the asterisks of Markdown emphasis, two before the word and two after it. The rule of
9 December 2026 read each such reply as not valid, and it read no other reply as not valid. Six
requests had no valid reply after three attempts. No arm had stopped and no label file existed. The
rule for a valid reply now deletes every asterisk and underscore from the first line before it
reads the word. The prompts are unchanged. The changed rule also applies to both panels of Study 2,
which take the rules of this study. Arm 1 is the first panel of Study 2, so the change is a
departure for Study 2 as well, and the results of Study 2 state it. The 83 records are not used,
and the panel starts again from an empty journal under the changed rule. The 83 records are
published with the data of this study, each with the level that the rule of 9 December 2026 gave
it.

### Figures and Criteria

The study reports the following.

- The Fleiss kappa of the panel, and the number of 2-2 splits.
- The table of the new panel labels against the published panel labels, with the number of findings
  whose label rose, fell or stayed.
- For each score, after the fitting code fits three thresholds to the new panel labels under the
  zero-underestimate condition: the exact matches, the overestimates, the ordinal loss and the
  leave-one-out accuracy. The same figures are reported with underestimates permitted, beside the
  number of underestimates.
- For score A, the same figures at the frozen thresholds.
- Every figure above for the 94 findings of the main labeled set alone.
- The table of the labels of arm 1 against the labels of arm 2, of arm 2 against arm 3, and of
  arm 3 against arm 4, with the number of findings whose label rose, fell or stayed.
- The Fleiss kappa and the fit figures of each score for the labels of arm 2 and for the labels of
  arm 4. They carry no verdict.
- For each persona in each arm, the number of findings on which its three replies were not the
  same level.
- The number of exact matches, overestimates and underestimates of score A and of each candidate
  on the 10 unmarked findings, at the thresholds fitted to the labels of arm 3.
- A table of every finding whose severity level differs between score A and the score with the most
  exact matches, with both panel labels. The score with the most exact matches is chosen among scores
  B, C, D, C-R and D-R, by the fit under the zero-underestimate condition on the 135 findings. The
  lower ordinal loss decides a tie, and then the order of Table 4. Both levels in the table come from
  thresholds fitted to the labels of this study under that condition. The table includes a finding
  with no panel label of this study, and states that it has none.

A score among B, C, D, C-R and D-R is reported as a candidate when both of the following hold on the
135 findings, under the zero-underestimate condition.

- Its number of exact matches is at least that of score A.
- Its ordinal loss is no greater than that of score A.

The panel labels of this study come from prompted AI-model personas, and the narratives state some
excluded facts. The study can therefore rank the scores, and it cannot validate one. Study 5 changes
no constant, whatever its result. When a candidate exists, the human assessors of Study 3 label the
same sheet under the same instruction in each round, and the second round decides. A change to the
base or to the terms of the rating is a new version of the model, with the thresholds fitted again.

## Model Change After the FedRAMP Reply of 14 December 2026

This section was added on 15 December 2026, before the fit that it describes was run. It states a
change to the terms of the rating, the method of the fit that follows the change, and what the fit
reports.

A FedRAMP staff reply of 14 December 2026, in discussion 146 of the FedRAMP community forum, states
that the intent of the rule VER-EVA-EPA is the impact if the vulnerability is exploited. The reply
is comment 20402865 of that discussion, and the paper cites it as FedRAMP (2026i). The reply
confirms the staff reply of 28 September 2026 that the section Study 5 cites: reachability and
exploitability do not move the rating. The reply is not rule text. The scoring owner ruled on 14
December 2026 that the rating moves to that reading. The scoring owner ruled on 15 December 2026 on
two inputs that the reply does not name, the ransomware campaign offset and the labels of the fit.

### Changed Terms

Table 5 gives the terms of the rating before and after the change. The adjusted score of the changed
model is score B of Table 4.

Table 5. Terms of the rating in the frozen model and in the changed model.

| Term | Frozen model | Changed model |
|---|---|---|
| CVSS base score, or the base score of the assumed vector | Base | Base |
| Classification offset, a positive offset multiplied by the base score divided by 10 | Added | Added |
| Proximate-vulnerability offsets | Added | Added |
| Cross-tenant data-access term | Added | Added |
| Exposure-tier offset | Added | Removed |
| Privileges Required and User Interaction offsets, with the offset for both required | Added | Removed |
| EPSS offset | Added | Removed |
| Ransomware campaign offset | Added | Removed |
| Public-data-exposure term | Added | Removed |
| Normalizing maximum | 21.0 | 21.0 |
| KEV minimum rating | Applied after the thresholds | Unchanged |

The ransomware campaign offset reads a known-threat signal. The reply does not name it, and the
scoring owner ruled that it leaves the rating with the exposure-tier, Privileges Required, User
Interaction and EPSS offsets. The public-data-exposure term has a condition on the exposure tier, so
it leaves the rating with the exposure-tier offset, as in score B. The deadline calculation and the
countermeasure credit are unchanged.

The changed model keeps the CVSS base score as the base, and the base score holds exploitability
metrics. Study 5 reported no score with the CVSS v3.1 Impact sub score as the base as a candidate.
The paper that states the changed model states this as a limit.

### Fit of the Thresholds

The fitting code fits three thresholds to the normalized score of the changed model. The fit uses the
94 findings of the main labeled set, the published panel labels and the zero-underestimate condition.
These are the findings, the labels and the condition of the fit of the frozen model. No label is
changed and no finding is removed.

The published panel labels were recorded while the labeling sheet showed the CVSS base score, the
exposure tier and the exploitability signals, as the section Study 5 states. The fit therefore has no
acceptance criterion on the number of exact matches. The reading of the rule decides the change of
terms, and the fit sets only the thresholds. The paper that states the changed model states that its
thresholds were fitted to labels recorded while the labeling sheet showed those inputs.

The fit reports the following.

- The three thresholds, the exact matches, the overestimates, the underestimates, the ordinal loss
  and the leave-one-out accuracy on the 94 findings, beside the same figures for the frozen model.
- The exact matches, the overestimates and the underestimates of the changed model at the fitted
  thresholds on the 41 labeled findings outside those 94, beside the same figures for the frozen
  model.
- A table of every finding of the 135 whose severity level differs between the frozen model and the
  changed model, with the published panel label and the panel label of arm 3 of Study 5.
- The fit of score B to the panel labels of arm 3, which the fit record already states.

The result is published in this repository under rule 4, whatever it is. The changed model with its
fitted thresholds is a new version of the model.

### Second Fit on Human Labels

Score B is a candidate of Study 5, so the human assessors of Study 3 label the sheet of Study 5 under
its instruction in each round. When the second round of Study 3 has recorded those labels, the fitting
code fits the thresholds of the changed model again to the human labels, under the zero-underestimate
condition. The result reports the figures of the section Fit of the Thresholds, beside the fit to the
published panel labels. The labels of the first round change no threshold.

### Studies 1 to 4

Studies 1 to 4 name the frozen model, its thresholds and offsets that leave the rating. A further
amendment states the effect of the change on each of those studies, before the data of that study
exist. The first panel of Study 2 has run, and the fit record states its result against the frozen
model.

### Amendment of 15 December 2026 After the First Fit

This amendment was written on 15 December 2026, after the fit of the section Fit of the Thresholds
was run. It states the result of that fit, two further changes to the model, and the fit that
follows them. Both changes were selected after the result was known, when the author knew the published
panel labels. The amendment is therefore not a statement made before the data existed, and the fit
record states it as a departure under rule 6.

**Result of the first fit.** On the 94 findings of the main labeled set, the changed model of Table 5
classifies 84 findings exactly, overestimates 10 and underestimates none, at the thresholds 0.1500,
0.3362 and 0.4714. At those thresholds, the changed model underestimates five of the 41 labeled
findings outside the main labeled set by one severity level: G93, G94, G95, G104 and G106. Each has
the published panel label Debilitating and the panel label Debilitating in arm 3 of Study 5. The
frozen model underestimates none of the 135 findings. The fit record states every figure of the
first fit.

**Cause.** The five findings divide into three cases.

- G93, G94 and G95 are a remote administration service or a database service that a scan observed as
  reachable from the internet, on an asset of the identity classification or of the multi-tenant
  federal data store classification. They have no CVSS score, so each takes the assumed vector of
  the reported severity high. That vector counts a loss of confidentiality only, and its base score
  is 7.5.
- G106 is a storage policy that grants public read of federal records. Its base score is 7.5, and
  the frozen model classifies it Debilitating through the public-data-exposure term, which Table 5
  removed.
- G104 has the same score in the changed model as G109. The two findings differ only in the exposure
  tier, and the panel labeled G104 Debilitating and G109 Disruptive.

**Further changes.** Table 6 gives the two changes. Each states a fact about the effect of
exploitation, and neither states how likely exploitation is or by what route an attacker arrives.
The paper that states the changed model states that both conditions read facts that the removed
exposure-tier offset also read.

Table 6. Changes to the changed model after the first fit.

| Subject | Changed model of Table 5 | Changed model after this amendment |
|---|---|---|
| Assumed vector of a finding when all four conditions of the list below hold | The assumed vector of the reported severity high, base score 7.5 | The assumed vector of the reported severity critical, base score 9.1 |
| Public-data-exposure term | Removed | Kept, with its conditions unchanged, at +1.0 in place of +0.5 |

The assumed vector changes when all of the following hold.

- The finding has no CVSS v3.0 or v3.1 score and no CVSS v3.0 or v3.1 vector.
- The reported severity is high.
- The finding reports a network port and is not a declared misconfiguration.
- The applied classification of the asset carries a High confidentiality requirement.

The size of the public-data-exposure term was selected from the sizes 0.5 to 1.5 in steps of 0.25,
as the smallest size at which G106 classifies at its panel label. The model keeps no third change
for G104. No input of the changed model separates G104 from G109, and G104 is in the KEV catalog, so
the KEV minimum rating applies to it after the thresholds.

**Exploratory figures.** Computations that were made before this amendment give the following
figures for the changed model after the two changes. The fit on the 94 findings is unchanged: 84
exact matches, 10 overestimates, no underestimate, and the thresholds 0.1500, 0.3362 and 0.4714. The
scores of five of the 135 findings change: G93, G94, G95, G96 and G106. At those thresholds, 115 of
the 135 findings classify exactly, 19 are overestimated and one, G104, is underestimated. G96
becomes a one-level overestimate. These figures are not a result of this plan until published code
recomputes them.

**Fit that follows.** The published fitting code computes the fit of the section Fit of the
Thresholds for the changed model after this amendment, with the same findings, labels and condition,
and reports the same figures. It also reports the following.

- Every figure for the changed model of Table 5, beside the changed model after this amendment.
- The number of exact matches, overestimates and underestimates on the 135 findings before the KEV
  minimum rating and after it, for the frozen model and for both changed models.
- The findings whose score differs between the two changed models.

**Limits.** The two changes were fitted to five findings that the first fit underestimated, and no
labeled finding that tests them was held out. The fit therefore shows that thresholds exist under
which the changed model underestimates one labeled finding before the KEV minimum rating. It does
not show that the two changes generalize. The human labels of Study 3 are the first labels that can
test them.

### Amendment of 16 December 2026 on the Countermeasure Credit

This amendment was written on 16 December 2026, after the fit record stated the fit of the changed
model. It states a change to the countermeasure credit and corrects one sentence of the amendment
above. No labeled finding has a countermeasure, so the amendment changes no figure of a fit.

**Countermeasure credit.** The section Changed Terms states that the deadline calculation and the
countermeasure credit are unchanged. The statement on the deadline calculation stands. The
statement on the countermeasure credit is superseded by a ruling of the scoring owner of 15
December 2026.

The credit of a finding is 1 minus the base score of its modified vector divided by the base score
of its vector. In the frozen model, a countermeasure changes the modified vector through any base
metric that it names. In the changed model, the modified vector takes only the changes to the
Confidentiality, Integrity and Availability metrics. A change that a countermeasure names for
Attack Vector, Attack Complexity or Privileges Required does not change the modified vector, so it
earns no credit on the rating. The limits on the credit are unchanged.

The reason is the reply that this section cites. It states that mitigation and response can lower
the estimate of the impact, and that exploitability and reachability do not move the rating. A
countermeasure that changes Attack Vector, Attack Complexity or Privileges Required changes how an
attacker reaches the vulnerability, which is the subject of the determinations of internet
reachability and of likely exploitation. The paper that states the changed model states which
metrics the credit reads.

**Correction.** The amendment after the first fit states that G104 and G109 differ only in the
exposure tier. The two findings differ in the exposure tier and in the EPSS percentile, as the fit
record states. G104 has the EPSS percentile 0.97, and G109 has none recorded. The changed model
reads neither input, so the statement that no input of the changed model separates G104 from G109
stands.

## Study 6. Likely-Exploitable and Internet-Reachable Determinations

This section was added on 19 December 2026, before any finding or label of the study exists. It
states four changes to the rules of the two determinations of the deadline calculation, and a study
that measures whether human assessors make the two determinations as the changed rules make them.

The likely-exploitable determination (VER-EVA-ELX) and the internet-reachable determination
(VER-EVA-EIR) select the column of the Remediation Timeframe Matrix. They do not enter the rating.
Studies 1 to 5 test the rating, and the labeled sets hold no label of either determination.

### Changed Rules

The scoring owner ruled on 18 and 19 December 2026 on the four changes of Table 7. The reason is
the reply that the section Model Change After the FedRAMP Reply of 14 December 2026 cites. A fact
about how an attacker reaches a vulnerability, or about how likely exploitation is, belongs to the
two determinations and not to the rating. After the amendment of 16 December 2026, a countermeasure
that changes Attack Vector changed neither the rating nor the deadline.

Table 7. Rules of the two determinations before and after the change.

| Subject | Rule before the change | Rule after the change |
|---|---|---|
| A value of "not exploitable" that a scan source supplies | The value is an explicit determination, and it selects the not-likely-exploitable column. | The value selects the not-likely-exploitable column only when the finding satisfies no condition of the exploitability test. A finding that satisfies a condition is likely exploitable. A determination that an operator records with a reason and a review date is unchanged. |
| The attack vector condition of the internet-reachable determination | A finding is reachable only when its attack vector is Network. | A finding with the attack vector Local and User Interaction Required keeps the value that the other rules give. A finding with the attack vector Adjacent or Physical, or with the attack vector Local and no user interaction, is determined not reachable. |
| A countermeasure that changes Attack Vector | The countermeasure has no effect on the determination. | The determination reads the attack vector after the countermeasure. A finding whose attack vector after the countermeasure is not reachable under the attack vector condition is determined not reachable. The rule applies only to a countermeasure that a named person approved. It does not apply to a finding that a scanner observed as reachable. |
| An asset that processes payloads that arrive from the internet | The exposure tier of the asset is the only source of an inferred value. | An operator can record for an asset, with a reason, that the asset processes payloads that arrive from the internet. A finding on that asset is inferred reachable, whatever the exposure tier of the asset. A value that a scanner observed and a value that an operator set on the finding take precedence. The attack vector condition still applies. |

The reason for the second change is the FedRAMP definition of an internet-reachable vulnerability,
which is one that a payload from the public internet can trigger. The CVSS v3.1 specification uses
the attack vector Local for an attacker with local access to the system and for an attacker who
relies on a user to open a malicious document. The second case can carry a payload from the
internet, and CVSS marks it with User Interaction Required.

No change of Table 7 changes a rating. The section Changed Terms states that the deadline
calculation is unchanged. Table 7 supersedes that statement for the four rules that it names. The
Remediation Timeframe Matrix and the exploitability test are unchanged. The four changes are a new
version of the model, and the paper that states that version states this study.

### Findings of the Study

The study set holds at least 48 new findings. A person other than the scoring owner writes them.
Each finding is a written scenario with a narrative and test inputs, in the form of the existing
labeled sets. The narrative states the facts that the two determinations need: what the
vulnerability is, how an attacker reaches the asset, what a scanner observed, which countermeasures
are in place and who approved them, and what the scan source reports about exploitation. The 135
findings of the five labeled sets are not used. None of them has a countermeasure, and none is on
an asset that an operator recorded as processing payloads from the internet.

Each finding is written for one case of Table 8, and the set holds at least four findings for each
case.

Table 8. Cases of the study set.

| Case | Determination | Facts of the finding |
|---|---|---|
| 1 | Likely exploitable | The scan source supplies "not exploitable", and the finding satisfies only the low-friction vector condition of the exploitability test. |
| 2 | Likely exploitable | The scan source supplies "not exploitable", and the finding satisfies the KEV, EPSS or LEV condition. |
| 3 | Likely exploitable | The scan source supplies "not exploitable", and the finding satisfies no condition. |
| 4 | Likely exploitable | The scan source supplies no value, and the finding satisfies no condition. |
| 5 | Likely exploitable | An operator recorded, with a reason and a review date, that the finding is not exploitable, and the finding satisfies the low-friction vector condition. |
| 6 | Internet-reachable | The attack vector is Network, the asset is in an internal exposure tier, and no scanner observed reachability. |
| 7 | Internet-reachable | The attack vector is Network, the asset is in an internal exposure tier, and an operator recorded that the asset processes payloads that arrive from the internet. |
| 8 | Internet-reachable | The attack vector is Local with User Interaction Required, and the asset is in a public exposure tier. |
| 9 | Internet-reachable | The attack vector is Adjacent or Physical, or Local with no user interaction, and the asset is in a public exposure tier. |
| 10 | Internet-reachable | The attack vector is Network, the asset is in a public exposure tier, a named person approved a countermeasure that changes Attack Vector, and no scanner observed reachability. |
| 11 | Internet-reachable | The facts of case 10, and a scanner observed the finding as reachable. |
| 12 | Internet-reachable | The facts of case 10, and no named person approved the countermeasure. |

The study runs in the following order.

1. The findings and their test inputs are written and published in this repository.
2. The scoring code of VER computes the two determinations of each finding under the rules after
   the change, and the determinations are published.
3. The assessors label the findings from the narrative only.
4. The labels are published.

### Amendment of 22 December 2026

This amendment was written on 22 December 2026. No finding and no label of the study existed when
it was written. It states the rules of the two determinations and of the deadline that version 2.0
of the paper changes or adds, seven cases that test them, and the facts that the narratives of
cases 1 to 12 fix under those rules.

**Changed rules.** The scoring owner ruled on 21 and 22 December 2026 on the changes of Table 9.
An internet-payload record is the record of Table 7 that an asset processes payloads that arrive
from the internet. An approved countermeasure is one that a named person approved. The changes of
Table 9 are rules of version 2.0 of the model, and no change of Table 9 changes a rating. The
section Changed Rules states that the exploitability test is unchanged. Table 9 supersedes that
statement. The Remediation Timeframe Matrix is unchanged.

Table 9. Rules of the two determinations and of the deadline before and in version 2.0.

| Subject | Rule before version 2.0 | Rule in version 2.0 |
|---|---|---|
| The seventh condition of the exploitability test, and a value of "not exploitable" that a scan source supplies | The exploitability test has no condition on internet reachability. A value of "not exploitable" that a scan source supplies selects the not-likely-exploitable column when the finding satisfies no condition of the test (Table 7). | The test has a seventh condition, which holds when the finding is internet-reachable and its CVSS vector has no privileges required (PR:N) and no user interaction (UI:N). The condition reads a vector that a source or a person supplied, and not an assumed vector. It reads the internet-reachable determination after an approved countermeasure that changes Attack Vector, so a finding that such a countermeasure makes not reachable does not meet it. A value of "not exploitable" that a scan source supplies does not select the not-likely-exploitable column for a finding that meets the condition. |
| A CVSS v4.0 supplemental Automatable value of yes | The exploitability test reads no CVSS v4.0 supplemental value. | A CVSS v4.0 vector that a source supplied with the supplemental value Automatable Yes (AU:Y) counts as an Automatable value of yes, which satisfies the exploitability test. |
| Unknown reachability | Reachability is unknown when no rule gives a value. Unknown reachability gives not reachable, and the finding is flagged. | Unknown reachability gives reachable, and the finding keeps its flag. The attack vector condition applies to that value. |
| A chain of forwarding paths | The internet-reachable determination reads no path between assets. | A forwarding path is a recorded path on which one asset passes the requests that it receives to a second asset. When a chain of forwarding paths from an internet-reachable asset reaches the asset of the finding, the finding is inferred reachable. The rule applies after an operator value, a scanner observation and an internet-payload record, and before the exposure tier. A chain has any length and visits each asset once. An approved payload-deflection countermeasure on an asset of the chain ends the chain at that asset. On the asset of the finding, it also stops the internet-payload record of that asset from applying. A payload-deflection countermeasure declares that it deflects the payloads that trigger the vulnerability before the vulnerable resource processes them, and it does not act on a finding that a scanner observed as reachable. A chain that gives reachable stops the read of an approved countermeasure that changes Attack Vector. |
| An operator value of reachable for a finding with the attack vector Local and no user interaction | Such a finding is determined not reachable, also when an operator set it as reachable (Table 7). | An operator value of reachable with a reason stands for such a finding. The reason is expected to name the path of the payload, and the model does not verify a reason. An internet-payload record of the asset does not have that effect. |
| An operator value of not reachable | An operator value set on the finding takes precedence over an inferred value, with no condition on a reason or a review date (Table 7). | The value applies only when it has a reason and a review date. The review date is later than the day of the record and not more than 365 days after it. After the review date, the value does not apply, and the next rule that applies gives the value. |
| A VEX value of false | The likely-exploitable determination reads no VEX value. | A VEX statement is a statement that the supplier of a product publishes about one vulnerability in that product. A status of "not affected" or "false positive" gives the VEX value false only with a justification label that describes the product, as the paper lists the statuses and the labels. Every other justification label, and free text, gives no VEX value. A VEX value applies after an operator determination and a KEV listing, and ahead of the other conditions of the exploitability test. |
| The deadline of a KEV-listed finding under an N0 attestation | A finding that an attestation rates N0 has no remediation deadline while the attestation is in effect. | A KEV-listed finding under an N0 attestation keeps the CISA due date as its deadline, when its KEV entry has one, and takes no timeframe of the Remediation Timeframe Matrix. |

**Added cases.** Table 10 adds cases 13 to 19 to the study set, in the form of Table 8. The study
set then holds 19 cases and at least 76 findings, with at least four findings for each case. The
minimum of 48 findings in the section Findings of the Study becomes 76.

Table 10. Cases added to the study set.

| Case | Determination | Facts of the finding |
|---|---|---|
| 13 | Likely exploitable | The finding is internet-reachable, its vector from a source has PR:N, UI:N and AC:H, it satisfies no other condition of the exploitability test, and the scan source supplies "not exploitable". The finding has no operator determination and no VEX value, and no approved countermeasure that changes Attack Vector covers it. |
| 14 | Internet-reachable | The attack vector is Network, and no source gives a reachability value. The finding has no scanner observation and no operator value, and its asset has no exposure tier, no internet-payload record and no forwarding path into it. No approved countermeasure that changes Attack Vector covers the finding. |
| 15 | Internet-reachable | The attack vector is Network, the asset is in an internal exposure tier, and the asset is reached through a chain of two recorded forwarding paths from an internet-reachable asset. No scanner observed reachability, no operator set a value, and the asset of the finding has no internet-payload record. |
| 16 | Internet-reachable | The facts of case 15, and a payload-deflection countermeasure acts on the middle asset of the chain for the finding. The countermeasure is in effect, it covers that asset, its applicability rule matches the finding, and a named person approved it. |
| 17 | Internet-reachable | The attack vector is Local with no user interaction, and an operator recorded the finding as reachable with a reason that names the path of the payload. No approved countermeasure that changes Attack Vector covers the finding. |
| 18 | Likely exploitable | The finding is not KEV-listed, satisfies no condition of the exploitability test, and has no operator determination and no scan-source value. A VEX statement of the supplier gives "not affected" with a justification label that describes the product. |
| 19 | Likely exploitable | The facts of case 18, except that the VEX statement gives "not affected" with a justification label that does not describe the product, or with free text only. |

A VEX value enters the likely-exploitable determination, so cases 18 and 19 test that
determination. The rule on the review date of an operator value and the rule on the Automatable
value have no case, because neither is a judgment that an assessor makes from a narrative. The
rule on the deadline of a KEV-listed finding under an N0 attestation has no case, because it is
not a rule of either determination. A VEX value of true, and the rule that merges several
statements of one supplier, have no case. Table 9 states the rule for a VEX value of false only,
and the paper states the other two rules.

**Cases 1 to 12 under version 2.0.** Table 8 is unchanged. The narratives of cases 1 to 12 fix the
following facts, so that each case still tests its rule under the rules of Table 9.

- The findings of case 1 are not internet-reachable, so that they satisfy only the low-friction
  vector condition.
- The findings of cases 3 and 4 are not internet-reachable, or have a vector with Privileges
  Required or User Interaction other than None.
- No VEX value applies to a finding of cases 1 to 4.
- The review date of the operator determination of case 5 is not more than 365 days after the day
  of the record and has not passed.
- The asset of each finding of case 6 has its internal exposure tier stated, no internet-payload
  record, no operator value and no chain of forwarding paths into it, so that its reachability is
  not unknown.
- No approved payload-deflection countermeasure acts on the asset of a finding of case 7.
- No operator set a finding of case 9 as reachable.
- Each finding of cases 10 to 12 has a vector that a source supplied, no internet-payload record
  applies to it, and no chain of forwarding paths reaches its asset.

Case 8 needs no further fact.

The assessors, the labels, the figures and the acceptance criteria are unchanged. Each statement of
the section Assessors and Labels or of the section Figures and Criteria that names Table 7 or
Table 8 applies in the same way to Table 9 or Table 10. The labeling sheet shows no rule of
Table 9 and no case of Table 10.

### Amendment of 24 December 2026

This amendment was written on 24 December 2026. No finding and no label of the study existed when
it was written. It states the one rule that version 3.0 of the paper changes.

**Changed rule.** The scoring owner ruled on 23 December 2026 on the deadline of a finding after a
change of its timeframe. The timeframe is the cell of the Remediation Timeframe Matrix that the
rating and the two determinations select. The stored deadline is the date that the previous
calculation of the finding gave, before the comparison with the CISA due date of a KEV-listed
finding. In version 2.0, a change of the rating or of a determination computed the deadline again
as the detection time plus the new timeframe. In version 3.0, a change that selects a shorter
timeframe gives the earlier of the stored deadline and the time of the calculation plus the new
timeframe. A change that selects a longer timeframe gives the later of the stored deadline and the
detection time plus the new timeframe. The first deadline of a finding is the detection time plus
the timeframe, as in version 2.0. The reason for the change is a FedRAMP staff reply of
23 December 2026 in FedRAMP community discussion 146, which states that an evaluation that gives a
worse rating starts a new clock with the timeframe of the new rating.

The changed rule is not a rule of either determination. Table 7, Table 9 and the Remediation
Timeframe Matrix are unchanged, and each rule of Table 9 is a rule of version 3.0. The study set,
the cases of Table 8 and Table 10, the assessors, the labels, the figures and the acceptance
criteria are unchanged. The section Figures and Criteria counts the findings on which the model
gives a longer deadline than the human label gives. That count compares the timeframes that the
determinations select, and the changed rule changes no timeframe. The changed rule has no case,
because it is not a judgment that an assessor makes from a narrative.

### Assessors and Labels

The assessors are those of Study 3, under the same conditions and in the same two rounds. The first
round uses the internal assessors and is reported as an internal result. Only the second round,
with independent assessors, can support or reject a rule. Each round has at least three assessors.

Each assessor answers two questions for each finding: whether the vulnerability is likely
exploitable, and whether it is internet-reachable. The labeling sheet shows the narrative of the
finding and the published FedRAMP text of the rules VER-EVA-ELX, VER-EVA-EIR and VER-EVA-AIA, with
the definitions of the terms that those rules use. The sheet shows no determination of the model,
no rule of Table 7, no case of Table 8, no rating and no deadline. An assessor sees no label of
another assessor. The order of the findings is set by a stable hash. The labeling sheet is
published in full.

A human label of a determination is the answer that a majority of the assessors give. A finding
with no majority for a determination receives no human label for it and is reported as a split.

### Figures and Criteria

Each round reports the following for each of the two determinations.

- The Fleiss kappa among the assessors.
- The share of the labeled findings on which the determination of the model equals the human
  label, with a 95 percent confidence interval.
- The number of findings on which the model determines not likely exploitable, or not
  internet-reachable, and the human label is the opposite. On such a finding the model gives a
  longer deadline than the human label gives.
- The number of findings on which the model determines likely exploitable, or internet-reachable,
  and the human label is the opposite.
- The same share and the same two counts for each case of Table 8.

A round meets the acceptance criteria when all of the following hold for each of the two
determinations.

- The determination of the model equals the human label on at least 85 percent of the labeled
  findings.
- The model gives a longer deadline than the human label gives on at most 5 percent of the labeled
  findings.

The first round is reported against the criteria, and its result changes no rule. A first round
that fails a criterion is reported as a failure, and the second round still runs.

The rules after the change are supported when the second round meets the criteria. A second round
that fails a criterion is reported as a failure of the rules. Each case of Table 8 in which the
model gives a longer deadline than the human label gives on a majority of the findings of the case
is then reported as a rule that the human labels do not support. A change to a rule after the
study is a new version of the model.

The study has two limits. The findings are written scenarios and are not sampled from scan
results, so a share of the study set is not a rate among the findings of a deployment. A case
holds as few as four findings, so the counts of one case describe that case and do not estimate a
rate for it.

## Order and Reporting

The studies run after the paper is released. Studies 1, 2 and 5 and Part A of Study 4 need no outside
party. The first round of Study 3 runs when the internal assessors are engaged, and the second round
runs when the open call has produced at least three assessors. Each round of Part B of Study 4 runs
after the same round of Study 3, with the same assessors. Each round of Study 6 also runs after the
same round of Study 3, with the same assessors. Each study, each part and each round is
reported when it completes, without waiting for the others.

The data of each study are added to this repository in the form of the existing labeled sets. The fit
record states each result beside its acceptance criteria. A later version of the paper reports the
results and revises the Limitations section to match them.
