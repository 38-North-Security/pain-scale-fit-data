# PAIN word-threshold calibration — blind labeling sheet

For each finding, put one word in the last column, judged on its **overall impact severity in context**. The CVSS, the asset it is on, its exposure, and the exploitability signals all count (they are shown for that reason). What is NOT judged here: how many agencies the system serves (breadth) and any hard asset cap — those are applied separately downstream.

- **minimal** — negligible effect
- **narrow** — contained / limited effect
- **disruptive** — serious effect on the system or its mission
- **debilitating** — catastrophic / mission-ending effect

The impact scalar and the authoring order are withheld on purpose. Label the finding, not a number.

| # | ID | Finding | Context | Your word |
|---|---|---|---|---|
| 1 | G128 | Verbose error discloses internal paths and library versions on the signing-key management service | the host holding the platform's token-signing keys; a mapped toehold here scopes an attack on the trust anchor · CVSS 3.7 · ID, Secrets & Control · Restricted-Segmented | |
| 2 | G125 | Authenticated export IDOR returns other tenants' full report archives from the shared store | the shared multi-tenant reporting store holding every customer's federal assessment data · CVSS 6.5 · Multi-Tenant Federal Data Store · Public-Authenticated | |
| 3 | G127 | Internal maintenance endpoint triggers destructive purge of the multi-tenant store without backup gating | recovery only from nightly snapshots; a purge loses up to a day of every tenant's data · CVSS 6.5 · Multi-Tenant Federal Data Store · Internal-Routable | |
| 4 | G126 | Tenant-admin console query returns rows belonging to other tenants | self-signup SaaS: anyone can register a tenant and self-grant the tenant-admin role that exploits this · CVSS 4.9 · Multi-Tenant Federal Data Store · Public-Authenticated | |
