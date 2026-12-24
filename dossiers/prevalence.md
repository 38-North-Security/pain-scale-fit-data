# Prevalence

This dossier documents the treatment of prevalence, one of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.5 of the white paper
The PAIN Scale summarizes it. Its bucket boundaries are justified, and its offsets are not
fitted (Section 2.4 of the white paper). A justified constant is a judgment value with a stated
derivation, a falsifiable check and a review interval, and no fit is claimed. A constant that is
not fitted is part of the model and has no effect in version 3.0.

## Definition

FedRAMP asks: "How much of the cloud service offering is affected by the vulnerability?"
(VER-EVA-EFA). The model reads prevalence as the share of the provider's estate that is affected,
computed separately for each tenant: the number of distinct active assets with a finding for the
CVE, divided by the number of active assets of the tenant.

A share of the whole estate is used, and not a share of one asset class. A base-image CVE that is
present on most assets of one class has spread through the offering, even if it is confined to
that class. A count of distinct asset classes is not part of the definition.

Prevalence is an input of the rating because the FedRAMP customer effect definitions state an
effect by its breadth. FRD-DCE names an effect that "interrupts use of the cloud service for most
users", and FRD-DCF one that "interrupts use of the cloud service for many users for less than 24
hours" (Section 6.5 of the white paper).

## Data Source

The factor reads two values:

- The numerator is the number of distinct active assets with a finding for the CVE. One
  vulnerability on one asset counts once.
- The denominator is the number of active assets of the tenant.

Both values are read when the ratio is requested. No prevalence value is stored, so the ratio
changes as soon as a new scan or a change to the active status of an asset changes the inputs.

## Formula

For a tenant with T active assets (T greater than 0) and a CVE on n of them:

- ratio = min(n / T, 1.0)
- reported ratio = the ratio rounded to 4 decimal places
- bucket = the bucket of the unrounded ratio (Table 1)

Table 1. Prevalence buckets and their offsets in version 3.0.

| Bucket | Range of the ratio | Prevalence offset in version 3.0 |
|---|---|---|
| 1 | 0 to 0.01 | 0 |
| 2 | above 0.01 to 0.05 | 0 |
| 3 | above 0.05 to 0.20 | 0 |
| 4 | above 0.20 to 0.50 | 0 |
| 5 | above 0.50 to 1.0 | 0 |

Each upper bound is inclusive. Two edge cases are defined:

- A ratio of exactly 0 is bucket 1. Every affected asset is inactive.
- When a tenant has no active assets, no ratio and no bucket are computed. "No data" and "bucket
  1" are different states. No ratio is computed across tenants.

The prevalence offset of the bucket of the vulnerability is added to the adjusted score (Equation 1
of the white paper), and a finding with no bucket takes zero. In version 3.0 the offset is zero for
each of the five buckets, so prevalence does not change the adjusted score, the severity level or
the rating. Prevalence does not enter the deadline.

## Class of Each Constant

The bucket boundaries 0.01, 0.05, 0.20 and 0.50 are justified. Observed prevalence ratios are
concentrated near zero. Most CVEs affect one host, one image or one small service, and only a
base-image or platform-wide CVE comes near the whole inventory. Evenly spaced boundaries at 0.2,
0.4, 0.6 and 0.8 would place nearly every CVE in bucket 1. Boundaries that are closer together
near zero place the bounds where the values are. The values are round numbers chosen so that each bound
can be stated in plain words ("more than one in five active assets"). No industry-validated
prevalence scale exists to fit against.

The falsifiable check is the collapse criterion. The boundaries do not distinguish vulnerabilities
when one bucket holds more than 90% of the catalog, or when buckets 4 and 5 stay empty across every
tenant for a review period. When the criterion is met, candidate boundaries are published, and the
boundaries change only in a tuning release whose study of the rating has an independent
reference (Section 2.6 of the white paper).

The review interval is quarterly against the observed distribution. The review is a measurement and
changes no value.

The 4-decimal rounding is for presentation only. Buckets use the unrounded ratio.

The limit of 1.0 is defensive. The numerator is a subset of the denominator in a consistent read.

The prevalence offsets are not fitted, and each is zero in version 3.0. Their order is asserted, so
the offset of a bucket is not lower than the offset of the bucket below it, and a tuning phase sets
the five values under that order. A value changes only in a tuning release, after a study with an
independent reference has a result (Section 2.6 of the white paper).

## Overlap With Other Inputs

In version 3.0 the prevalence offset is zero, so prevalence does not change the score and cannot
count any evidence twice. It also measures something different from each scored factor:

- Agency count: the agency count is the number of federal agencies that the asset serves.
  Prevalence is a share of the assets of one tenant. A CVE can be highly prevalent in a one-agency
  estate and nearly absent in a ten-agency estate.
- The count of affected assets: the count states how many. Prevalence states how much of the
  offering. Ten assets are most of an estate of twelve and very little of an estate of ten
  thousand.
- Reachability: the exposure tier measures where an asset is. Prevalence measures how many assets
  carry the CVE. A CVE on one internet-facing host has high exposure and low prevalence.
- Exploitability and known threats: EPSS and KEV describe exploitation across the whole
  population. Prevalence describes one estate and carries no exploitation evidence.
- Criticality, privilege and proximate vulnerabilities: each reads one asset, one finding or one
  vulnerability, not a share of the estate.
- Detectability: it has no term.

## Comparison With Public Frameworks

- SSVC: Mission Prevalence measures how essential the affected component is to the mission
  (Minimal, Support, Essential). That is a judgment close to criticality, not a share of assets.
  Utility considers how widely an exploit is useful across the population. Neither measures the
  share of the estate of one provider. FedRAMP's question is a question about share, so the model
  answers with a ratio over the tenant's own inventory.
- CVSS: it has no prevalence metric. Every CVSS metric group scores one vulnerability on one
  system.
- EPSS: it forecasts exploitation anywhere in the next 30 days. It states nothing about how widely
  a CVE is present in one estate.
- FedRAMP: it states the factor as a question and gives no measurement method.

## Limitations

1. The denominator is the estate as the asset inventory of the tenant records it. Incomplete scan
   coverage lowers the denominator and raises every ratio until all assets are known.
2. A change of an asset from active to inactive changes the ratio without a new finding. A change
   in a ratio is not by itself evidence of spread or of remediation.
3. The reported ratio and the bucket can seem to disagree within 0.00005 of a bound. A ratio of
   0.05004 is reported as 0.05 and is in bucket 3. The unrounded ratio decides the bucket.
4. An absent ratio means "not computable". It is not 0 and it is not bucket 1.
5. No external framework gives an estate-share scale to adopt, so the treatment is the model's own.
6. The prevalence offset is zero in version 3.0, so prevalence does not change a rating, and it
   does not enter the deadline (Section 8.4 of the white paper).
