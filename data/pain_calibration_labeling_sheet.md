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
| 2 | G60 | Authenticated deserialization on multi-tenant federal data store, segmented | CVSS 8.1 · Multi-Tenant Federal Data Store · Restricted-Segmented | |
| 3 | G61 | Authentication bypass exposing identity tokens in control plane, segmented | CVSS 7.5 · ID, Secrets & Control · Restricted-Segmented | |
| 4 | G62 | Authenticated remote code execution on single-tenant federal data store, internal | CVSS 8.8 · Single-Tenant Federal Data Store · Internal-Routable · KEV | |
| 5 | G02 | Verbose stack-trace disclosure in ancillary internal build-status tool | CVSS 4.3 · Ancillary · Restricted-Segmented · 1 co-located high-sev | |
| 6 | G63 | Unauthenticated remote code execution in non-federal public-authenticated service | CVSS 9.8 · Non-Fed Processing · Public-Authenticated · KEV | |
| 7 | G03 | Self-XSS in ancillary internal notes widget requiring victim paste | CVSS 3.1 · Ancillary · Internal-Routable | |
| 8 | G64 | Authenticated RCE amid a cluster of same-product CVEs, Fed-processing app | CVSS 8.8 · Fed Processing · Public-Authenticated · 6 co-located high-sev · 4-CVE product cluster | |
| 9 | G65 | Unauthenticated wormable RCE with scope change on the public API gateway | CVSS 10.0 · Boundary Asset · Public-Unauthenticated · KEV · EPSS 0.99 · ransomware · 7 co-located high-sev · 4-CVE product cluster | |
| 10 | G01 | Missing HSTS and CSP headers on ancillary internal ops dashboard | CVSS 3.1 · Ancillary · Internal-Routable | |
| 11 | G15 | Stored XSS in ancillary internal wiki requiring an authenticated author | CVSS 5.4 · Ancillary · Internal-Routable | |
| 12 | G66 | Unauthenticated RCE in the internet-facing identity and secrets service | CVSS 9.8 · ID, Secrets & Control · Public-Unauthenticated · KEV · EPSS 0.97 · ransomware | |
| 13 | G06 | Outdated jQuery dependency with low-severity CVE in non-federal admin UI | CVSS 3.1 · Non-Fed Processing · Internal-Routable · EPSS 0.22 · 2-CVE product cluster | |
| 14 | G14 | CSRF forcing a preference change in non-federal internal collaboration app | CVSS 4.3 · Non-Fed Processing · Internal-Routable | |
| 15 | G67 | Unauthenticated RCE on the multi-tenant federal data store front end | CVSS 9.8 · Multi-Tenant Federal Data Store · Public-Authenticated · KEV · EPSS 0.98 · 4-CVE product cluster | |
| 16 | G07 | Directory listing exposes static assets on segmented ancillary host | CVSS 4.3 · Ancillary · Restricted-Segmented | |
| 17 | G17 | Resource-exhaustion denial of service in ancillary internal API worker | CVSS 5.3 · Ancillary · Restricted-Segmented | |
| 18 | G68 | Unauthenticated scope-changing RCE on the public authenticating gateway | CVSS 10.0 · Boundary Asset · Public-Authenticated · KEV | |
| 19 | G04 | CSRF on low-value preferences endpoint of ancillary internal app | CVSS 4.3 · Ancillary · Internal-Routable | |
| 20 | G16 | IDOR information disclosure of records in ancillary reporting service | CVSS 5.9 · Ancillary · Restricted-Segmented | |
| 21 | G69 | Unauthenticated RCE and full compromise of the KMS and secrets store | CVSS 9.8 · ID, Secrets & Control · Internal-Routable · KEV · EPSS 0.96 · ransomware · 5 co-located high-sev · 3-CVE product cluster | |
| 22 | G05 | Open redirect in ancillary internal status-page proxy link handler | CVSS 4.3 · Ancillary · Restricted-Segmented | |
| 23 | G11 | Config-file disclosure exposing internal service URLs on segmented ancillary host | CVSS 5.3 · Ancillary · Restricted-Segmented | |
| 24 | G10 | Hardcoded non-production test credential in ancillary sample script | CVSS 3.3 · Ancillary · Restricted-Segmented | |
| 25 | G13 | Authenticated path-traversal file read in ancillary internal document service | CVSS 4.9 · Non-Fed Processing · Internal-Routable | |
| 26 | G08 | Clickjacking via missing X-Frame-Options on ancillary internal feedback form | CVSS 4.3 · Ancillary · Internal-Routable | |
| 27 | G12 | Authenticated blind SQL injection reading data in non-federal reporting panel | CVSS 4.9 · Non-Fed Processing · Restricted-Segmented | |
| 28 | G88 | Authenticated RCE paired with a kernel privilege-escalation CVE on the multi-tenant federal data store host | CVSS 7.2 · Multi-Tenant Federal Data Store · Internal-Routable · RCE+LPE pair | |
| 29 | G09 | Legacy TLS 1.0 still enabled on non-federal internal metrics endpoint | CVSS 3.7 · Non-Fed Processing · Restricted-Segmented | |
| 30 | G89 | Admin-only RCE with a matching local privilege-escalation CVE on an ancillary segmented worker | CVSS 6.7 · Ancillary · Restricted-Segmented · RCE+LPE pair | |
| 31 | G19 | Local log tampering via unsafe path handling in non-federal internal daemon | CVSS 4.0 · Non-Fed Processing · Internal-Routable | |
| 32 | G18 | Local privileged config read in Fed-processing batch job on segmented host | CVSS 4.4 · Fed Processing · Restricted-Segmented | |
| 33 | G82 | Authenticated cross-tenant federal record read via broken access control on the multi-tenant store | CVSS 6.5 · Multi-Tenant Federal Data Store · Internal-Routable | |
| 34 | G83 | Unauthenticated stored XSS on the identity provider login page harvesting credentials | CVSS 6.1 · ID, Secrets & Control · Public-Unauthenticated | |
| 35 | G80 | Open redirect on the single-tenant federal data store login portal | CVSS 4.3 · Single-Tenant Federal Data Store · Public-Unauthenticated | |
| 36 | G39 | Authenticated broken-access-control data read in Fed-processing internal API | CVSS 5.9 · Fed Processing · Internal-Routable | |
| 37 | G81 | Deprecated TLS 1.1 cipher suite enabled on the multi-tenant federal data store endpoint | CVSS 3.7 · Multi-Tenant Federal Data Store · Public-Authenticated | |
| 38 | G38 | Local privileged code execution on multi-tenant federal data store host | CVSS 5.5 · Multi-Tenant Federal Data Store · Restricted-Segmented | |
| 39 | G86 | Unauthenticated ransomware encrypting the multi-tenant federal data store (no host code execution) | CVSS 8.6 · Multi-Tenant Federal Data Store · Public-Authenticated · ransomware | |
| 40 | G37 | Authenticated resource-exhaustion DoS on single-tenant federal data store | CVSS 5.0 · Single-Tenant Federal Data Store · Restricted-Segmented | |
| 41 | G87 | Authenticated RCE with a local privilege-escalation CVE on the same Fed-processing host | CVSS 8.8 · Fed Processing · Restricted-Segmented · RCE+LPE pair | |
| 42 | G36 | Minor auth info leak on segmented reverse-proxy management port | CVSS 3.7 · Boundary Asset · Restricted-Segmented | |
| 43 | G84 | Unauthenticated internet-facing RCE (no public exploit yet) on the identity and secrets service | CVSS 9.8 · ID, Secrets & Control · Public-Unauthenticated | |
| 44 | G35 | Admin-only secrets read in the identity and secrets management UI | CVSS 4.9 · ID, Secrets & Control · Internal-Routable | |
| 45 | G85 | Unauthenticated bulk exfiltration of one tenant's federal records via IDOR | CVSS 7.5 · Single-Tenant Federal Data Store · Public-Authenticated | |
| 46 | G34 | Authenticated remote code execution in ancillary segmented job runner | CVSS 8.8 · Ancillary · Restricted-Segmented | |
| 47 | G33 | Unauthenticated sensitive disclosure in Fed-processing internal API | CVSS 5.9 · Fed Processing · Internal-Routable | |
| 48 | G32 | Stored XSS in Fed-processing internal operator console notes | CVSS 6.1 · Fed Processing · Internal-Routable | |
| 49 | G31 | Authenticated IDOR reading rows on single-tenant federal data store | CVSS 5.9 · Single-Tenant Federal Data Store · Restricted-Segmented | |
| 50 | G30 | Admin remote code execution in non-federal segmented batch service | CVSS 7.2 · Non-Fed Processing · Restricted-Segmented | |
| 51 | G73 | Unauthenticated mass exfiltration of the entire multi-tenant federal record set via SQL injection | CVSS 9.1 · Multi-Tenant Federal Data Store · Public-Unauthenticated · EPSS 0.96 | |
| 52 | G72 | Unauthenticated ransomware-delivering RCE on single-tenant federal data store | CVSS 9.8 · Single-Tenant Federal Data Store · Public-Unauthenticated · KEV · EPSS 0.97 · ransomware | |
| 53 | G71 | Unauthenticated wormable scope-changing RCE in the Fed-processing gateway | CVSS 10.0 · Fed Processing · Public-Unauthenticated · KEV · EPSS 0.99 | |
| 54 | G70 | Unauthenticated internet-facing RCE on the multi-tenant federal data store | CVSS 9.8 · Multi-Tenant Federal Data Store · Public-Unauthenticated · KEV · ransomware · 6 co-located high-sev · 3-CVE product cluster | |
| 55 | G46 | Authenticated SQL injection reading cross-tenant rows on multi-tenant store | CVSS 6.5 · Multi-Tenant Federal Data Store · Restricted-Segmented | |
| 56 | G77 | Missing HSTS and CSP headers on the multi-tenant federal data store public UI | CVSS 3.1 · Multi-Tenant Federal Data Store · Public-Unauthenticated | |
| 57 | G47 | Authenticated remote code execution in Fed-processing worker, segmented | CVSS 8.8 · Fed Processing · Restricted-Segmented | |
| 58 | G76 | Unauthenticated disclosure of the KMS signing keys from the control plane | CVSS 8.6 · ID, Secrets & Control · Public-Unauthenticated · EPSS 0.97 | |
| 59 | G44 | Authenticated deserialization leading to code execution, ancillary internal | CVSS 8.1 · Ancillary · Internal-Routable | |
| 60 | G75 | Unauthenticated destructive wipe of the boundary gateway and its backing store | CVSS 8.6 · Boundary Asset · Public-Unauthenticated · ransomware | |
| 61 | G45 | Unauthenticated bulk record disclosure on single-tenant federal data store | CVSS 7.5 · Single-Tenant Federal Data Store · Restricted-Segmented | |
| 62 | G59 | Unauthenticated denial of service crashing the API gateway, segmented | CVSS 7.5 · Boundary Asset · Restricted-Segmented | |
| 63 | G74 | Unauthenticated mass integrity corruption of federal records across all tenants | CVSS 9.1 · Multi-Tenant Federal Data Store · Public-Unauthenticated · EPSS 0.95 | |
| 64 | G42 | Unauthenticated federal record disclosure via IDOR in Fed-processing service | CVSS 5.9 · Fed Processing · Restricted-Segmented | |
| 65 | G58 | Unauthenticated remote code execution in internet-facing ancillary service | CVSS 9.8 · Ancillary · Public-Unauthenticated · KEV · ransomware | |
| 66 | G43 | Admin-only SSRF on the API gateway reaching internal metadata | CVSS 4.9 · Boundary Asset · Restricted-Segmented | |
| 67 | G40 | RCE via malicious file upload needing user action, ancillary segmented | CVSS 8.8 · Ancillary · Restricted-Segmented | |
| 68 | G79 | Clickjacking via missing X-Frame-Options on the boundary gateway admin console | CVSS 4.3 · Boundary Asset · Public-Authenticated | |
| 69 | G41 | Stored XSS in single-tenant federal data store customer portal | CVSS 6.1 · Single-Tenant Federal Data Store · Restricted-Segmented | |
| 70 | G78 | Verbose stack-trace disclosure on the identity and secrets service | CVSS 3.7 · ID, Secrets & Control · Internal-Routable | |
| 71 | G28 | Unauthenticated sensitive data disclosure in non-federal segmented service | CVSS 5.9 · Non-Fed Processing · Restricted-Segmented | |
| 72 | G51 | Privilege escalation to admin in the IAM and secrets service, segmented | CVSS 7.2 · ID, Secrets & Control · Restricted-Segmented | |
| 73 | G29 | Local deserialization leading to code execution in ancillary segmented agent | CVSS 6.8 · Ancillary · Restricted-Segmented | |
| 74 | G50 | Unauthenticated partial denial of service degrading the API gateway | CVSS 5.3 · Boundary Asset · Restricted-Segmented | |
| 75 | G53 | Unauthenticated remote code execution in Fed-processing service, segmented | CVSS 9.8 · Fed Processing · Restricted-Segmented · KEV | |
| 76 | G48 | Unauthenticated deserialization with data tamper on single-tenant federal store | CVSS 6.8 · Single-Tenant Federal Data Store · Restricted-Segmented | |
| 77 | G52 | Admin-only remote code execution on multi-tenant federal data store host | CVSS 7.2 · Multi-Tenant Federal Data Store · Restricted-Segmented | |
| 78 | G24 | Authenticated SQL injection reading data in non-federal internal analytics | CVSS 6.5 · Non-Fed Processing · Restricted-Segmented | |
| 79 | G49 | Unauthenticated remote code execution in ancillary segmented service | CVSS 9.8 · Ancillary · Restricted-Segmented · KEV | |
| 80 | G55 | Authenticated RCE reachable cross-tenant on multi-tenant federal data store | CVSS 8.8 · Multi-Tenant Federal Data Store · Restricted-Segmented | |
| 81 | G25 | Admin-only remote code execution in ancillary segmented job worker | CVSS 7.2 · Ancillary · Restricted-Segmented | |
| 82 | G54 | Unauthenticated deserialization on single-tenant federal data store, internal | CVSS 8.1 · Single-Tenant Federal Data Store · Internal-Routable | |
| 83 | G26 | SSRF reaching internal metadata service from non-federal segmented API | CVSS 6.4 · Non-Fed Processing · Restricted-Segmented | |
| 84 | G125 | Authenticated export IDOR returns other tenants' full report archives from the shared store | the shared multi-tenant reporting store holding every customer's federal assessment data · CVSS 6.5 · Multi-Tenant Federal Data Store · Public-Authenticated | |
| 85 | G57 | Authenticated SQL injection on the public API gateway backing datastore | CVSS 6.5 · Boundary Asset · Internal-Routable | |
| 86 | G27 | Authenticated limited command injection in non-federal segmented worker | CVSS 6.3 · Non-Fed Processing · Restricted-Segmented | |
| 87 | G56 | Unauthenticated secrets and token disclosure from the identity service | CVSS 7.5 · ID, Secrets & Control · Internal-Routable | |
| 88 | G20 | Username enumeration via login-response timing on ancillary segmented portal | CVSS 5.3 · Ancillary · Restricted-Segmented | |
| 89 | G127 | Internal maintenance endpoint triggers destructive purge of the multi-tenant store without backup gating | recovery only from nightly snapshots; a purge loses up to a day of every tenant's data · CVSS 6.5 · Multi-Tenant Federal Data Store · Internal-Routable | |
| 90 | G21 | Authenticated SSRF to cloud metadata in non-federal segmented service | CVSS 4.9 · Non-Fed Processing · Restricted-Segmented | |
| 91 | G126 | Tenant-admin console query returns rows belonging to other tenants | self-signup SaaS: anyone can register a tenant and self-grant the tenant-admin role that exploits this · CVSS 4.9 · Multi-Tenant Federal Data Store · Public-Authenticated | |
| 92 | G22 | Privileged limited command injection in non-federal segmented admin console | CVSS 5.2 · Non-Fed Processing · Restricted-Segmented | |
| 93 | G90 | Unauthenticated wormable RCE with scope change plus a local privilege-escalation CVE on the public API gateway | CVSS 10.0 · Boundary Asset · Public-Unauthenticated · KEV · EPSS 0.99 · ransomware · 6 co-located high-sev · 4-CVE product cluster · RCE+LPE pair | |
| 94 | G23 | Reflected XSS in non-federal segmented support console search field | CVSS 6.1 · Non-Fed Processing · Restricted-Segmented | |
