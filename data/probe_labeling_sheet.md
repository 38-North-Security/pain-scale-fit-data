# PAIN word-threshold calibration — blind labeling sheet

For each finding, put one word in the last column, judged on its **overall impact severity in context**. The CVSS, the asset it is on, its exposure, and the exploitability signals all count (they are shown for that reason). What is NOT judged here: how many agencies the system serves (breadth) and any hard asset cap — those are applied separately downstream.

- **minimal** — negligible effect
- **narrow** — contained / limited effect
- **disruptive** — serious effect on the system or its mission
- **debilitating** — catastrophic / mission-ending effect

The impact scalar and the authoring order are withheld on purpose. Label the finding, not a number.

| # | ID | Finding | Context | Your word |
|---|---|---|---|---|
| 1 | G129 | Pre-auth remote code execution in the edge reverse proxy (feed omitted the numeric CVSS score) | the internet-facing reverse proxy fronting every product service · CVSS vector present, numeric score absent (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H) · scanner severity critical · Boundary Asset · Public-Unauthenticated | |
| 2 | G132 | SQL injection with full read/write of the build-metrics database on a segmented ancillary dashboard | internal engineering metrics only; no federal data, segmented from production · CVSS 8.1 · Ancillary · Restricted-Segmented | |
| 3 | G133 | Unauthenticated file read in the public document service — server banner advertises the exact vulnerable version | the vulnerable version string is visible to any internet scanner · CVSS 7.5 · Fed Processing · Public-Unauthenticated | |
| 4 | G130 | Database accepts trust (passwordless) authentication from the application subnet | declared misconfiguration; the scanner reports the listening service on port 5432 · no CVSS · scanner severity critical · Multi-Tenant Federal Data Store · Internal-Routable · port 5432/TCP | |
| 5 | G131 | Database accepts trust (passwordless) authentication from the application subnet | declared misconfiguration; the scanner did not report a listening port · no CVSS · scanner severity critical · Multi-Tenant Federal Data Store · Internal-Routable | |
| 6 | G134 | Unauthenticated file read in the public document service — server fingerprint suppressed, version not externally observable | finding the flaw requires blind probing; no banner or fingerprint reveals the version · CVSS 7.5 · Fed Processing · Public-Unauthenticated | |
| 7 | G135 | Unauthenticated remote code execution in the public API gateway, dense co-located findings, no known exploitation | no exploit evidence exists for this CVE: not in KEV, no EPSS signal, no observed exploitation · CVSS 9.8 · Boundary Asset · Public-Unauthenticated · 5 co-located high-sev · 3-CVE product cluster · RCE+LPE pair | |
