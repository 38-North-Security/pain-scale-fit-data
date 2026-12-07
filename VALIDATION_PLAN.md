# Validation Plan for the PAIN Scale Fit

This plan states how four limits of the PAIN Scale fit will be tested. The paper states the limits in
its Limitations section: no labeled set was held out, the panel is four prompted AI-model personas of
one model family, no independent human validation exists, and the offset sizes are asserted. Studies
1 to 3 test the first three limits, and Study 4 tests the fourth. The plan fixes the method and the
acceptance criteria of each study before any new data exist. A reader can therefore compare each
later result with the criteria that were set for it.

## Rules That Apply to Every Study

The following rules were fixed before any study began.

1. The model is frozen at version 1.3 of the paper. The thresholds, the offsets, the declared-fact
   terms, the substitute base scores and the normalizing maximum keep the values that the paper states.
   Study 4 computes scores under other offset values in order to compare them with the frozen values.
   Those computations change no constant of the model.

   Amendment of 6 December 2026. The exposure substitute base score and the misconfiguration
   substitute base score were removed from the model. A finding with no CVSS score and no CVSS vector
   takes an assumed CVSS v3.1 vector chosen by its reported severity, as the fit record states in the
   section Assumed Vectors in Place of the Substitute Base Scores. The three thresholds, the offsets,
   the declared-fact terms and the normalizing maximum are unchanged. The fit record names the 19
   labeled findings that the change affects.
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
under rule 5. A panel label is the severity level that three or four personas choose. A 2-2 split
receives no panel label and is reported as a split.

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
| Confidentiality, integrity and availability requirements of the winning classification | CR, IR and AR | High, Medium or Low, as the paper states for the classification |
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
2. A panel round isolates one offset and separates it beyond what its size explains.
3. Ratings in use show systematic mis-ranking traced to one classification or tier.

A fit of an offset uses a new labeled set in which one input varies at a time. That set is held to the
rules of this plan, and a part of it is held out.

## Order and Reporting

The studies run after the paper is released. Studies 1 and 2 and Part A of Study 4 need no outside
party. The first round of Study 3 runs when the internal assessors are engaged, and the second round
runs when the open call has produced at least three assessors. Each round of Part B of Study 4 runs
after the same round of Study 3, with the same assessors. Each study, each part and each round is
reported when it completes, without waiting for the others.

The data of each study are added to this repository in the form of the existing labeled sets. The fit
record states each result beside its acceptance criteria. A later version of the paper reports the
results and revises the Limitations section to match them.
