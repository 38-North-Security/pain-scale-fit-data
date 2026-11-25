# Validation Plan for the PAIN Scale Fit

This plan states how four limits of the PAIN Scale fit will be tested. The paper states the limits in
its Limitations section: no labeled set was held out, the panel is four prompted AI-model personas of
one model family, no independent human validation exists, and the offset sizes are asserted. The plan
fixes the method and the acceptance criteria of each study before any new data exist. A reader can
therefore compare each later result with the criteria that were set for it.

## Rules That Apply to Every Study

The following rules were fixed before any study began.

1. The model is frozen at version 1.0 of the paper. The thresholds, the offsets, the declared-fact
   terms, the substitute base scores and the normalizing maximum keep the values that the paper states.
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
The assessors also grade the rating table, which the panel never labeled: for a sample of findings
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
classification, exposure tier or signal also meets the first condition of the next section.

## Offset Sizes

The offset sizes stay asserted until evidence requires a fit. About twenty free sizes cannot be fitted
to the existing labeled sets. A fit of the affected offset is carried out when any of the following
occurs.

1. Study 3 finds disagreement concentrated in one classification, exposure tier or signal.
2. A panel round isolates one offset and separates it beyond what its size explains.
3. Ratings in use show systematic mis-ranking traced to one classification or tier.

A fit of an offset uses a new labeled set in which one input varies at a time. That set is held to the
rules of this plan, and a part of it is held out.

## Order and Reporting

The studies run after the paper is released. Studies 1 and 2 need no outside party. The first round of
Study 3 runs when the internal assessors are engaged, and the second round runs when the open call has
produced at least three assessors. Each study and each round is reported when it completes, without
waiting for the others.

The data of each study are added to this repository in the form of the existing labeled sets. The fit
record states each result beside its acceptance criteria. A later version of the paper reports the
results and revises the Limitations section to match them.
