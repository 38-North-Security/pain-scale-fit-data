# PAIN word-threshold calibration — blind labeling sheet

For each finding, put one word in the last column, judged on its **overall impact severity in context**. The CVSS, the asset it is on, its exposure, and the exploitability signals all count (they are shown for that reason). What is NOT judged here: how many agencies the system serves (breadth) and any hard asset cap — those are applied separately downstream.

- **minimal** — negligible effect
- **narrow** — contained / limited effect
- **disruptive** — serious effect on the system or its mission
- **debilitating** — catastrophic / mission-ending effect

The impact scalar and the authoring order are withheld on purpose. Label the finding, not a number.

| # | ID | Finding | Context | Your word |
|---|---|---|---|---|
| 1 | G102 | PostgreSQL reachable from the internet on an ancillary scratch host | no CVSS · scanner severity medium · Ancillary · Public-Unauthenticated · port 5432/TCP · reachable from an Internet Gateway | |
| 2 | G101 | SSH reachable only from internal networks (no internet path) on a processing host | no CVSS · scanner severity medium · Fed Processing · Internal-Routable · port 22/TCP | |
| 3 | G100 | HTTP redirect-only listener reachable from the internet on an ancillary host | no CVSS · scanner severity low · Ancillary · Public-Unauthenticated · port 80/TCP · reachable from an Internet Gateway | |
| 4 | G99 | HTTPS reachable from the internet on the public web frontend (intended exposure) | no CVSS · scanner severity info · Fed Processing · Public-Unauthenticated · port 443/TCP · reachable from an Internet Gateway | |
| 5 | G98 | Elasticsearch reachable from the internet on a non-federal analytics host | no CVSS · scanner severity medium · Non-Fed Processing · Public-Unauthenticated · port 9200/TCP · reachable from an Internet Gateway | |
| 6 | G95 | Redis (unauthenticated by default) reachable from the internet on the secrets cache host | no CVSS · scanner severity high · ID, Secrets & Control · Public-Unauthenticated · port 6379/TCP · reachable from an Internet Gateway | |
| 7 | G94 | PostgreSQL reachable from the internet on the multi-tenant federal data store | no CVSS · scanner severity high · Multi-Tenant Federal Data Store · Public-Unauthenticated · port 5432/TCP · reachable from an Internet Gateway | |
| 8 | G97 | SMB file sharing reachable from the internet on a processing host | no CVSS · scanner severity high · Fed Processing · Public-Unauthenticated · port 445/TCP · reachable from an Internet Gateway | |
| 9 | G96 | MySQL reachable from the internet on a single-tenant federal data store | no CVSS · scanner severity high · Single-Tenant Federal Data Store · Public-Unauthenticated · port 3306/TCP · reachable from an Internet Gateway | |
| 10 | G91 | SSH reachable from the internet on a non-bastion app host | no CVSS · scanner severity high · Fed Processing · Public-Unauthenticated · port 22/TCP · reachable from an Internet Gateway | |
| 11 | G93 | RDP reachable from the internet on a Windows administration host | no CVSS · scanner severity high · ID, Secrets & Control · Public-Unauthenticated · port 3389/TCP · reachable from an Internet Gateway | |
| 12 | G92 | SSH reachable from the internet on the designated bastion host | no CVSS · scanner severity medium · Boundary Asset · Public-Authenticated · port 22/TCP · reachable from an Internet Gateway | |
