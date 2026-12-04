# Prevalence

This dossier documents the treatment of prevalence, one of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.5 of the white paper
The PAIN Scale summarizes it. Its class is justified (Section 2.4 of the white paper): every
constant is a judgment value with a stated derivation, a falsifiable check and a review interval.
No fit is claimed.

## Definition

FedRAMP asks: "How much of the cloud service offering is affected by the vulnerability?"
(VER-EVA-EFA). The model reads prevalence as the share of the provider's estate that is affected,
computed separately for each tenant: the number of distinct active assets with a finding for the
CVE, divided by the number of active assets of the tenant.

A share of the whole estate is used, and not a share of one asset class. A base-image CVE that is
present on most assets of one class has spread through the offering, even if it is confined to
that class. A count of distinct asset classes is not part of the definition.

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

Table 1. Prevalence buckets.

| Bucket | Range of the ratio |
|---|---|
| 1 | 0 to 0.01 |
| 2 | above 0.01 to 0.05 |
| 3 | above 0.05 to 0.20 |
| 4 | above 0.20 to 0.50 |
| 5 | above 0.50 to 1.0 |

Each upper bound is inclusive. Two edge cases are defined:

- A ratio of exactly 0 is bucket 1. Every affected asset is inactive.
- When a tenant has no active assets, no ratio and no bucket are computed. "No data" and "bucket
  1" are different states. No ratio is computed across tenants.

Prevalence does not enter the adjusted score, the severity level, the rating or the deadline.

## Class of Each Constant

The bucket boundaries 0.01, 0.05, 0.20 and 0.50 are justified. Observed prevalence ratios are
concentrated near zero. Most CVEs affect one host, one image or one small service, and only a
base-image or platform-wide CVE comes near the whole inventory. Evenly spaced boundaries at 0.2,
0.4, 0.6 and 0.8 would place nearly every CVE in bucket 1. Boundaries that are closer together
near zero place the bounds where the values are. The values are round numbers chosen so that each bound
can be stated in plain words ("more than one in five active assets"). No industry-validated
prevalence scale exists to fit against.

The falsifiable check is the collapse criterion: the boundaries do not distinguish vulnerabilities
if one bucket holds more than 90% of the catalog, or if buckets 4 and 5 stay empty across every
tenant for a review period. The boundaries are then changed.

The review interval is quarterly against the observed distribution, and at any panel round that
considers making the factor change the score.

The 4-decimal rounding is for presentation only. Buckets use the unrounded ratio.

The limit of 1.0 is defensive. The numerator is a subset of the denominator in a consistent read.

Making prevalence affect the rating would require a full fitting round: labeled findings that vary
prevalence, blind panel labels, a recomputed normalizing maximum and a refit of the thresholds.

## Overlap With Other Inputs

Prevalence does not change the score, so it cannot count any evidence twice. It also measures
something different from each scored factor:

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
- Criticality, privilege and proximate vulnerabilities: each reads one asset or one finding, not a
  share of the estate.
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

1. The denominator is the estate as the product knows it. Incomplete scan coverage lowers the
   denominator and raises every ratio until all assets are known.
2. A change of an asset from active to inactive changes the ratio without a new finding. A change
   in a ratio is not by itself evidence of spread or of remediation.
3. The reported ratio and the bucket can seem to disagree within 0.00005 of a bound. A ratio of
   0.05004 is reported as 0.05 and is in bucket 3. The unrounded ratio decides the bucket.
4. An absent ratio means "not computable". It is not 0 and it is not bucket 1.
5. No external framework gives an estate-share scale to adopt, so the treatment is the model's own.
