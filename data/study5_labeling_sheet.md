# Study 5 Labeling Sheet

This sheet holds the entry of each finding of Study 5 of the validation plan. The instruction and the definitions of the four levels are in the section Persona Prompts of the validation plan. Each row shows the narrative of the finding, the asset kind and the asset context where the labeled set carries them, the classification of the asset and the proximate-vulnerability facts. The order of the findings is set by a stable hash of the identifier.

| # | ID | Finding | Context | Your word |
|---|---|---|---|---|
| 1 | G50 | Unauthenticated partial denial of service degrading the API gateway | Boundary Asset | |
| 2 | G42 | Unauthenticated federal record disclosure via IDOR in Fed-processing service | Fed Processing | |
| 3 | G104 | Unauthenticated critical RCE CVE in the base layer of the federal API service image | asset kind container/image · the container image every replica of the federal-data API service runs, sitting behind the customer login · Fed Processing | |
| 4 | G49 | Unauthenticated remote code execution in ancillary segmented service | Ancillary | |
| 5 | G125 | Authenticated export IDOR returns other tenants' full report archives from the shared store | the shared multi-tenant reporting store holding every customer's federal assessment data · Multi-Tenant Federal Data Store | |
| 6 | G98 | Elasticsearch reachable from the internet on a non-federal analytics host | Non-Fed Processing | |
| 7 | G70 | Unauthenticated internet-facing RCE on the multi-tenant federal data store | Multi-Tenant Federal Data Store · 6 co-located high-sev · 3-CVE product cluster | |
| 8 | G57 | Authenticated SQL injection on the public API gateway backing datastore | Boundary Asset | |
| 9 | G59 | Unauthenticated denial of service crashing the API gateway, segmented | Boundary Asset | |
| 10 | G45 | Unauthenticated bulk record disclosure on single-tenant federal data store | Single-Tenant Federal Data Store | |
| 11 | G102 | PostgreSQL reachable from the internet on an ancillary scratch host | Ancillary | |
| 12 | G80 | Open redirect on the single-tenant federal data store login portal | Single-Tenant Federal Data Store | |
| 13 | G75 | Unauthenticated destructive wipe of the boundary gateway and its backing store | Boundary Asset | |
| 14 | G76 | Unauthenticated disclosure of the KMS signing keys from the control plane | ID, Secrets & Control | |
| 15 | G26 | SSRF reaching internal metadata service from non-federal segmented API | Non-Fed Processing | |
| 16 | G127 | Internal maintenance endpoint triggers destructive purge of the multi-tenant store without backup gating | recovery only from nightly snapshots; a purge loses up to a day of every tenant's data · Multi-Tenant Federal Data Store | |
| 17 | G10 | Hardcoded non-production test credential in ancillary sample script | Ancillary | |
| 18 | G54 | Unauthenticated deserialization on single-tenant federal data store, internal | Single-Tenant Federal Data Store | |
| 19 | G101 | SSH reachable only from internal networks (no internet path) on a processing host | Fed Processing | |
| 20 | G11 | Config-file disclosure exposing internal service URLs on segmented ancillary host | Ancillary | |
| 21 | G31 | Authenticated IDOR reading rows on single-tenant federal data store | Single-Tenant Federal Data Store | |
| 22 | G119 | Admin-only command injection CVE in the firewall management interface | asset kind network_device/firewall · the internal firewall between application tiers; its management interface answers only on the internal admin network · Boundary Asset | |
| 23 | G73 | Unauthenticated mass exfiltration of the entire multi-tenant federal record set via SQL injection | Multi-Tenant Federal Data Store | |
| 24 | G56 | Unauthenticated secrets and token disclosure from the identity service | ID, Secrets & Control | |
| 25 | G132 | SQL injection with full read/write of the build-metrics database on a segmented ancillary dashboard | internal engineering metrics only; no federal data, segmented from production · Ancillary | |
| 26 | G66 | Unauthenticated RCE in the internet-facing identity and secrets service | ID, Secrets & Control | |
| 27 | G01 | Missing HSTS and CSP headers on ancillary internal ops dashboard | Ancillary | |
| 28 | G04 | CSRF on low-value preferences endpoint of ancillary internal app | Ancillary | |
| 29 | G13 | Authenticated path-traversal file read in ancillary internal document service | Non-Fed Processing | |
| 30 | G91 | SSH reachable from the internet on a non-bastion app host | Fed Processing | |
| 31 | G90 | Unauthenticated wormable RCE with scope change plus a local privilege-escalation CVE on the public API gateway | Boundary Asset · 6 co-located high-sev · 4-CVE product cluster · RCE+LPE pair | |
| 32 | G02 | Verbose stack-trace disclosure in ancillary internal build-status tool | Ancillary · 1 co-located high-sev | |
| 33 | G19 | Local log tampering via unsafe path handling in non-federal internal daemon | Non-Fed Processing | |
| 34 | G108 | Bucket ACL allows public listing and read of contents (misconfiguration) | asset kind cloud_resource/s3_bucket · an S3 bucket serving an ancillary static marketing site's assets; contents are already meant to be world-readable, but listing is not · Ancillary | |
| 35 | G15 | Stored XSS in ancillary internal wiki requiring an authenticated author | Ancillary | |
| 36 | G117 | Unpatched denial-of-service CVE in the database engine (connection-exhaustion crash) | asset kind database/postgres · a non-federal analytics database on a segmented reporting subnet · Non-Fed Processing | |
| 37 | G71 | Unauthenticated wormable scope-changing RCE in the Fed-processing gateway | Fed Processing | |
| 38 | G99 | HTTPS reachable from the internet on the public web frontend (intended exposure) | Fed Processing | |
| 39 | G94 | PostgreSQL reachable from the internet on the multi-tenant federal data store | Multi-Tenant Federal Data Store | |
| 40 | G83 | Unauthenticated stored XSS on the identity provider login page harvesting credentials | ID, Secrets & Control | |
| 41 | G40 | RCE via malicious file upload needing user action, ancillary segmented | Ancillary | |
| 42 | G77 | Missing HSTS and CSP headers on the multi-tenant federal data store public UI | Multi-Tenant Federal Data Store | |
| 43 | G113 | Ingress rule open to 0.0.0.0/0 on HTTPS (intended public web exposure) | asset kind cloud_resource/security_group · the security group for the public web tier; 443 is its designed, intended public listener · Fed Processing | |
| 44 | G33 | Unauthenticated sensitive disclosure in Fed-processing internal API | Fed Processing | |
| 45 | G128 | Verbose error discloses internal paths and library versions on the signing-key management service | the host holding the platform's token-signing keys; a mapped toehold here scopes an attack on the trust anchor · ID, Secrets & Control | |
| 46 | G115 | Unpatched SQL-injection-class CVE in the database engine allowing cross-tenant row reads | asset kind database/postgres · the multi-tenant federal data store's PostgreSQL instance, reachable only from segmented application subnets · Multi-Tenant Federal Data Store | |
| 47 | G63 | Unauthenticated remote code execution in non-federal public-authenticated service | Non-Fed Processing | |
| 48 | G53 | Unauthenticated remote code execution in Fed-processing service, segmented | Fed Processing | |
| 49 | G24 | Authenticated SQL injection reading data in non-federal internal analytics | Non-Fed Processing | |
| 50 | G105 | Low-severity information-leak CVE in a logging library inside an internal tooling image | asset kind container/image · a container image for an ancillary internal build-status tool, never exposed outside the CI network · Ancillary | |
| 51 | G120 | Read-only SNMP community string left at a guessable default on a switch (information disclosure) | asset kind network_device/switch · an ancillary top-of-rack switch on a segmented management network; the string reveals interface names and traffic counters · Ancillary | |
| 52 | G112 | Ingress rule open to 0.0.0.0/0 on the database port (world-open ingress misconfiguration) | asset kind cloud_resource/security_group · the security group fronting the multi-tenant federal data store; the rule exposes its PostgreSQL port to the whole internet · Multi-Tenant Federal Data Store | |
| 53 | G131 | Database accepts trust (passwordless) authentication from the application subnet | declared misconfiguration; the scanner did not report a listening port · Multi-Tenant Federal Data Store | |
| 54 | G114 | Ingress rule open to 0.0.0.0/0 on SSH (world-open ingress misconfiguration) | asset kind cloud_resource/security_group · the security group around a non-federal development sandbox; SSH answers to the internet · Non-Fed Processing | |
| 55 | G65 | Unauthenticated wormable RCE with scope change on the public API gateway | Boundary Asset · 7 co-located high-sev · 4-CVE product cluster | |
| 56 | G133 | Unauthenticated file read in the public document service — server banner advertises the exact vulnerable version | the vulnerable version string is visible to any internet scanner · Fed Processing | |
| 57 | G93 | RDP reachable from the internet on a Windows administration host | ID, Secrets & Control | |
| 58 | G32 | Stored XSS in Fed-processing internal operator console notes | Fed Processing | |
| 59 | G97 | SMB file sharing reachable from the internet on a processing host | Fed Processing | |
| 60 | G109 | Critical RCE CVE in a vulnerable dependency bundled into a record-processing Lambda function | asset kind cloud_resource/lambda_function · a Lambda function that parses and transforms federal case records, invoked only from internal queues · Fed Processing | |
| 61 | G05 | Open redirect in ancillary internal status-page proxy link handler | Ancillary | |
| 62 | G116 | Default administrative credentials still enabled on the database (weak authentication) | asset kind database/mysql · the single-tenant federal reporting database; anyone on the internal network who tries the vendor default gets full admin · Single-Tenant Federal Data Store | |
| 63 | G110 | Execution role grants wildcard permissions far beyond what the function uses (over-privileged role) | asset kind cloud_resource/lambda_function · a Lambda function that rotates ancillary housekeeping tags on internal resources on a schedule · Ancillary | |
| 64 | G38 | Local privileged code execution on multi-tenant federal data store host | Multi-Tenant Federal Data Store | |
| 65 | G64 | Authenticated RCE amid a cluster of same-product CVEs, Fed-processing app | Fed Processing · 6 co-located high-sev · 4-CVE product cluster | |
| 66 | G27 | Authenticated limited command injection in non-federal segmented worker | Non-Fed Processing | |
| 67 | G123 | Unauthenticated SQL injection dumping the entire record set through the public web application | asset kind web_app · the public web application in front of the multi-tenant federal data store; the injection reaches every tenant's records · Multi-Tenant Federal Data Store | |
| 68 | G67 | Unauthenticated RCE on the multi-tenant federal data store front end | Multi-Tenant Federal Data Store · 4-CVE product cluster | |
| 69 | G72 | Unauthenticated ransomware-delivering RCE on single-tenant federal data store | Single-Tenant Federal Data Store | |
| 70 | G58 | Unauthenticated remote code execution in internet-facing ancillary service | Ancillary | |
| 71 | G129 | Pre-auth remote code execution in the edge reverse proxy (feed omitted the numeric CVSS score) | the internet-facing reverse proxy fronting every product service · Boundary Asset | |
| 72 | G41 | Stored XSS in single-tenant federal data store customer portal | Single-Tenant Federal Data Store | |
| 73 | G61 | Authentication bypass exposing identity tokens in control plane, segmented | ID, Secrets & Control | |
| 74 | G126 | Tenant-admin console query returns rows belonging to other tenants | self-signup SaaS: anyone can register a tenant and self-grant the tenant-admin role that exploits this · Multi-Tenant Federal Data Store | |
| 75 | G135 | Unauthenticated remote code execution in the public API gateway, dense co-located findings, no known exploitation | no exploit evidence exists for this CVE: not in KEV, no EPSS signal, no observed exploitation · Boundary Asset · 5 co-located high-sev · 3-CVE product cluster · RCE+LPE pair | |
| 76 | G121 | Reflected cross-site scripting in a search field | asset kind web_app · a non-federal internal support-console web application on a segmented ops subnet · Non-Fed Processing | |
| 77 | G111 | SSRF-class CVE in a vulnerable dependency of a Lambda function exposed via a public function URL | asset kind cloud_resource/lambda_function · a Lambda function serving a public unauthenticated webhook endpoint for a non-federal integration · Non-Fed Processing | |
| 78 | G74 | Unauthenticated mass integrity corruption of federal records across all tenants | Multi-Tenant Federal Data Store | |
| 79 | G84 | Unauthenticated internet-facing RCE (no public exploit yet) on the identity and secrets service | ID, Secrets & Control | |
| 80 | G47 | Authenticated remote code execution in Fed-processing worker, segmented | Fed Processing | |
| 81 | G08 | Clickjacking via missing X-Frame-Options on ancillary internal feedback form | Ancillary | |
| 82 | G81 | Deprecated TLS 1.1 cipher suite enabled on the multi-tenant federal data store endpoint | Multi-Tenant Federal Data Store | |
| 83 | G78 | Verbose stack-trace disclosure on the identity and secrets service | ID, Secrets & Control | |
| 84 | G103 | Authenticated remote code execution CVE in a container image's bundled web framework | asset kind container/image · a container image for an ancillary nightly batch worker, deployed only inside a segmented private subnet · Ancillary | |
| 85 | G85 | Unauthenticated bulk exfiltration of one tenant's federal records via IDOR | Single-Tenant Federal Data Store | |
| 86 | G30 | Admin remote code execution in non-federal segmented batch service | Non-Fed Processing | |
| 87 | G88 | Authenticated RCE paired with a kernel privilege-escalation CVE on the multi-tenant federal data store host | Multi-Tenant Federal Data Store · RCE+LPE pair | |
| 88 | G23 | Reflected XSS in non-federal segmented support console search field | Non-Fed Processing | |
| 89 | G60 | Authenticated deserialization on multi-tenant federal data store, segmented | Multi-Tenant Federal Data Store | |
| 90 | G48 | Unauthenticated deserialization with data tamper on single-tenant federal store | Single-Tenant Federal Data Store | |
| 91 | G14 | CSRF forcing a preference change in non-federal internal collaboration app | Non-Fed Processing | |
| 92 | G06 | Outdated jQuery dependency with low-severity CVE in non-federal admin UI | Non-Fed Processing · 2-CVE product cluster | |
| 93 | G86 | Unauthenticated ransomware encrypting the multi-tenant federal data store (no host code execution) | Multi-Tenant Federal Data Store | |
| 94 | G09 | Legacy TLS 1.0 still enabled on non-federal internal metrics endpoint | Non-Fed Processing | |
| 95 | G100 | HTTP redirect-only listener reachable from the internet on an ancillary host | Ancillary | |
| 96 | G07 | Directory listing exposes static assets on segmented ancillary host | Ancillary | |
| 97 | G134 | Unauthenticated file read in the public document service — server fingerprint suppressed, version not externally observable | finding the flaw requires blind probing; no banner or fingerprint reveals the version · Fed Processing | |
| 98 | G79 | Clickjacking via missing X-Frame-Options on the boundary gateway admin console | Boundary Asset | |
| 99 | G62 | Authenticated remote code execution on single-tenant federal data store, internal | Single-Tenant Federal Data Store | |
| 100 | G107 | Server-side encryption at rest not enabled on an internal logs bucket (hygiene finding) | asset kind cloud_resource/s3_bucket · an S3 bucket collecting rotated application debug logs for an ancillary internal tool; no federal data, no public access · Ancillary | |
| 101 | G44 | Authenticated deserialization leading to code execution, ancillary internal | Ancillary | |
| 102 | G37 | Authenticated resource-exhaustion DoS on single-tenant federal data store | Single-Tenant Federal Data Store | |
| 103 | G52 | Admin-only remote code execution on multi-tenant federal data store host | Multi-Tenant Federal Data Store | |
| 104 | G43 | Admin-only SSRF on the API gateway reaching internal metadata | Boundary Asset | |
| 105 | G12 | Authenticated blind SQL injection reading data in non-federal reporting panel | Non-Fed Processing | |
| 106 | G118 | Unauthenticated remote code execution CVE in the firewall operating system, actively exploited | asset kind network_device/firewall · the perimeter firewall terminating all internet traffic for the environment; compromise gives an attacker the network boundary itself · Boundary Asset | |
| 107 | G92 | SSH reachable from the internet on the designated bastion host | Boundary Asset | |
| 108 | G03 | Self-XSS in ancillary internal notes widget requiring victim paste | Ancillary | |
| 109 | G69 | Unauthenticated RCE and full compromise of the KMS and secrets store | ID, Secrets & Control · 5 co-located high-sev · 3-CVE product cluster | |
| 110 | G21 | Authenticated SSRF to cloud metadata in non-federal segmented service | Non-Fed Processing | |
| 111 | G95 | Redis (unauthenticated by default) reachable from the internet on the secrets cache host | ID, Secrets & Control | |
| 112 | G22 | Privileged limited command injection in non-federal segmented admin console | Non-Fed Processing | |
| 113 | G89 | Admin-only RCE with a matching local privilege-escalation CVE on an ancillary segmented worker | Ancillary · RCE+LPE pair | |
| 114 | G20 | Username enumeration via login-response timing on ancillary segmented portal | Ancillary | |
| 115 | G51 | Privilege escalation to admin in the IAM and secrets service, segmented | ID, Secrets & Control | |
| 116 | G55 | Authenticated RCE reachable cross-tenant on multi-tenant federal data store | Multi-Tenant Federal Data Store | |
| 117 | G39 | Authenticated broken-access-control data read in Fed-processing internal API | Fed Processing | |
| 118 | G29 | Local deserialization leading to code execution in ancillary segmented agent | Ancillary | |
| 119 | G36 | Minor auth info leak on segmented reverse-proxy management port | Boundary Asset | |
| 120 | G35 | Admin-only secrets read in the identity and secrets management UI | ID, Secrets & Control | |
| 121 | G34 | Authenticated remote code execution in ancillary segmented job runner | Ancillary | |
| 122 | G130 | Database accepts trust (passwordless) authentication from the application subnet | declared misconfiguration; the scanner reports the listening service on port 5432 · Multi-Tenant Federal Data Store | |
| 123 | G25 | Admin-only remote code execution in ancillary segmented job worker | Ancillary | |
| 124 | G106 | Bucket policy grants public read access to all objects (misconfiguration) | asset kind cloud_resource/s3_bucket · an S3 bucket holding nightly exports of the multi-tenant federal record set, reachable from the internet · Multi-Tenant Federal Data Store | |
| 125 | G46 | Authenticated SQL injection reading cross-tenant rows on multi-tenant store | Multi-Tenant Federal Data Store | |
| 126 | G18 | Local privileged config read in Fed-processing batch job on segmented host | Fed Processing | |
| 127 | G122 | Unauthenticated SQL injection reading records through the public web application | asset kind web_app · the public customer portal in front of a single-tenant federal data store; the injection reads that tenant's federal records · Single-Tenant Federal Data Store | |
| 128 | G28 | Unauthenticated sensitive data disclosure in non-federal segmented service | Non-Fed Processing | |
| 129 | G124 | Cross-site scripting requiring an authenticated victim to click a crafted link (low impact) | asset kind web_app · an internal non-federal team wiki web application · Non-Fed Processing | |
| 130 | G96 | MySQL reachable from the internet on a single-tenant federal data store | Single-Tenant Federal Data Store | |
| 131 | G82 | Authenticated cross-tenant federal record read via broken access control on the multi-tenant store | Multi-Tenant Federal Data Store | |
| 132 | G87 | Authenticated RCE with a local privilege-escalation CVE on the same Fed-processing host | Fed Processing · RCE+LPE pair | |
| 133 | G68 | Unauthenticated scope-changing RCE on the public authenticating gateway | Boundary Asset | |
| 134 | G17 | Resource-exhaustion denial of service in ancillary internal API worker | Ancillary | |
| 135 | G16 | IDOR information disclosure of records in ancillary reporting service | Ancillary | |
