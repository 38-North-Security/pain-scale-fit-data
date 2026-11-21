# Prevalence

This is the factor dossier for prevalence, one of the eight factors that FedRAMP 20x rule
VER-EVA-EFA names (the rule's earlier identifier was FRR-VDR-10). Section 6.5 of the white paper
The PAIN Scale summarizes it. Its class is justified (section 1.1 of the white paper): every
constant is a judgment value with a stated derivation, a falsifiable check and a review cadence.
No empirical fit is claimed.

## Definition

FedRAMP asks: "How much of the cloud service offering is affected by the vulnerability?"
(VER-EVA-EFA). VER reads prevalence as the share of the offering that a vulnerability touches,
measured for each tenant: the number of distinct active assets with a finding for the CVE, divided
by the tenant's number of active assets.

VER reads "how much of the offering" as the extent of spread. A base-image CVE present on most of
one asset class has spread through the offering and should rank as prevalent, even if it stays in
that one class. A count of distinct asset classes is not part of the definition and is not built.

## Data source

- Numerator: distinct active assets with a finding for the CVE. One vulnerability on one asset
  counts once.
- Denominator: the tenant's active assets.
- Both values are read live at read time. No prevalence value is stored and nothing syncs it, so
  the ratio moves as soon as ingest or a change to an asset's active status moves the inputs.
- Both reads are confined to the requesting tenant.

## Formula

For a tenant with T active assets (T greater than 0) and a CVE on n of them:

- ratio = min(n / T, 1.0)
- displayed ratio = the ratio rounded to 4 decimal places
- bucket = the bucket of the unrounded ratio

| Bucket | Range of the ratio |
|---|---|
| 1 | 0 to 0.01 |
| 2 | above 0.01 to 0.05 |
| 3 | above 0.05 to 0.20 |
| 4 | above 0.20 to 0.50 |
| 5 | above 0.50 to 1.0 |

Each upper bound is inclusive. Three edge cases are deliberate:

- A ratio of exactly 0 is bucket 1. Every affected asset is inactive: a dead CVE.
- When the tenant has zero active assets, or the read spans tenants, no ratio and no bucket are
  given. "No data" and "bucket 1" are different states. A ratio blended across tenants is the wrong
  number for every reader.
- A value printed in a generated report is a snapshot. It can differ from the live value as the
  estate changes. One report uses one denominator throughout.

The ratio and the bucket appear in the vulnerability catalog and in the FedRAMP reports, with
filter bounds and a sort key. Filters and sorting use the unrounded ratio.

Prevalence does not change the score. It never feeds the adjusted scalar, the severity word, the
rating or a deadline.

## Provenance of every constant

- The bucket bounds 0.01, 0.05, 0.20 and 0.50: justified. Real prevalence ratios cluster near
  zero. Most CVEs touch one host, one image or one small service, and only a base-image or
  platform-wide CVE comes near the whole inventory. Even cuts at 0.2, 0.4, 0.6 and 0.8 would put
  nearly every CVE in bucket 1. Log-spaced cuts put the bounds where the values are. The values are
  round steps chosen so that each bound can be said in plain words ("more than one in five active
  assets"). No industry-validated prevalence scale exists to fit against.
- Falsifiable check: the bounds are wrong if the bucket distribution collapses. That is, if more
  than 90% of catalog CVEs fall in one bucket across tenants with a computable denominator, or if
  buckets 4 and 5 stay empty across every tenant for a whole review period. Then the bounds move.
  The check runs from the catalog alone.
- Review cadence: quarterly against the observed distribution, and at any panel round that
  considers making the factor change the score.
- The 4-decimal display: presentation only. It separates one asset in ten thousand. Buckets and
  filters ignore it.
- The 1.0 cap: defensive. The numerator is a subset of the denominator in a consistent read.

Making prevalence change the score would take a full panel round: labeled scenarios that vary
prevalence, blind labels, a new normalizing maximum, and a refit of the word thresholds. A switch
alone cannot do it.

## Overlap with every other signal

Prevalence does not change the score, so it cannot count anything twice. It is also a
separate measurement from each scored factor:

- Agency breadth: breadth counts the federal agencies the asset serves, a reach across agencies.
  Prevalence is a share of one tenant's assets. A CVE can be highly prevalent in a one-agency
  estate and barely present in a ten-agency estate.
- The raw count of affected assets: the count says how many. Prevalence says how much of the
  offering. Ten assets is most of an estate of twelve and very little of an estate of ten thousand.
- Reachability: the tier measures where an asset sits. Prevalence measures how many assets carry
  the CVE. A CVE on one internet-facing host is high exposure and low prevalence.
- Exploitability and known threats: EPSS and KEV describe exploitation across the whole
  population. Prevalence describes one estate and carries no exploitation signal.
- Criticality, privilege and proximate vulnerabilities: each reads one asset or one finding, not a
  share of the estate.
- Detectability: it has no term.

A change that makes prevalence move the score must repeat this comparison against the offsets in
force at that time.

## Position against the public frameworks

- SSVC: Mission Prevalence measures how essential the affected component is to the mission
  (Minimal, Support, Essential). That is a judgment close to criticality, not a share of assets.
  Utility looks at how widely an exploit pays off across the population. Neither measures the
  share of one provider's estate. FedRAMP's question is a share question, so VER answers with a
  ratio over the tenant's own inventory.
- CVSS has no prevalence metric. Every CVSS metric group scores one vulnerability on one system.
- EPSS forecasts exploitation anywhere in the next 30 days. It says nothing about how widely a CVE
  sits in one estate.
- FedRAMP states the factor as a question and gives no measurement method.

## Disclosed limits

1. The denominator is the estate as VER knows it. Incomplete ingest shrinks the denominator and
   inflates every ratio until all assets are known.
2. Any change of an asset from active to inactive moves the ratio without a new finding. A tenant
   can lower a CVE's prevalence by marking affected assets inactive. A change in a ratio is not by
   itself evidence of spread or of remediation.
3. The displayed ratio and the bucket can seem to disagree within 0.00005 of a bound. A raw ratio
   of 0.05004 shows as 0.05 and falls in bucket 3. The unrounded ratio is the one that counts.
4. Absence means "not computable". A reader that turns absence into 0 or bucket 1 misreads it.
5. The denominator and the numerator are read separately, without a shared snapshot. A change
   between the two reads can make one ratio reflect two slightly different states of the estate.
   The next read corrects it, and the 1.0 cap bounds the worst result.
6. A read across tenants gets no prevalence, because no single honest ratio across tenants exists.
7. No external framework offers a share-of-estate scale, so this treatment is VER's own.
