"""Server-side request, HTTP-layer, cache, exposure and configuration classes."""

from findbugs.kb import CS, PS, WSTG, VulnClass as V

CLASSES = [
    V(
        id="ssrf", name="Server-side request forgery",
        summary="The server fetches an attacker-supplied URL, reaching internal services or cloud metadata.",
        cwe=(918,), owasp=("A01:2025",), owasp_api=("API7:2023",), wstg=("WSTG-INPV-19",),
        cvss_range=(6.5, 9.9), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N", vrt="P2",
        signals=(
            "URL / host / file parameters fetched server-side (webhooks, importers, previews, PDF renderers)",
            "out-of-band callback when pointed at a host you control",
            "different responses or timing for internal targets (127.0.0.1, 10/8, 169.254.169.254)",
            "filter bypasses via redirects, alternate IP encodings, DNS rebinding, URL-parser confusion",
        ),
        params=("url", "uri", "link", "src", "source", "dest", "target", "feed", "callback", "webhook",
                "image_url", "img_url", "proxy", "fetch", "load", "endpoint", "host", "domain", "site", "remote"),
        paths=("/webhook", "/import", "/fetch", "/proxy", "/preview", "/pdf", "/render", "/unfurl"),
        confirm="Prove with an out-of-band callback to YOUR server first. If you reach an internal service, "
                "read only an innocuous banner or the metadata service's instance-id — never credentials.",
        remediation="Allow-list destinations; resolve and pin the IP, rejecting private/link-local ranges; "
                    "disable redirects; isolate fetchers on a network without internal access; require IMDSv2.",
        chains_with=("rce", "info-disclosure", "cloud"),
        refs=(("PortSwigger Academy — SSRF", PS + "ssrf"),
              ("OWASP SSRF Prevention Cheat Sheet", CS + "Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"),
              ("Orange Tsai — A New Era of SSRF: Exploiting URL Parsers in Trending Programming Languages (Black Hat USA 2017)",
               "https://www.blackhat.com/docs/us-17/thursday/us-17-Tsai-A-New-Era-Of-SSRF-Exploiting-URL-Parser-In-Trending-Programming-Languages.pdf")),
    ),
    V(
        id="request-smuggling", name="HTTP request smuggling / desync",
        summary="Front-end and back-end servers disagree on where a request ends, letting requests be smuggled.",
        cwe=(444,), owasp=("A02:2025",), wstg=("WSTG-INPV-15",),
        cvss_range=(7.5, 9.8), default_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N", vrt="P1",
        signals=(
            "CL.TE / TE.CL / TE.TE parsing discrepancies (timing-based detection)",
            "HTTP/2 downgrading to HTTP/1.1 at the edge (H2.CL / H2.TE)",
            "client-side desync: the server ignores Content-Length on some endpoints",
            "obfuscated Transfer-Encoding headers handled inconsistently",
        ),
        confirm="Use timing-based detection only; any confirmation must affect only YOUR OWN follow-up "
                "request. Never capture or poison other users' requests.",
        remediation="Use HTTP/2 end to end; normalise ambiguous requests at the edge; reject requests with "
                    "both Content-Length and Transfer-Encoding; keep proxies patched.",
        chains_with=("cache-poisoning", "xss", "auth-bypass"),
        refs=(("PortSwigger Academy — HTTP request smuggling", PS + "request-smuggling"),
              ("James Kettle — HTTP Desync Attacks: Request Smuggling Reborn (Black Hat USA 2019)",
               "https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn"),
              ("James Kettle — HTTP/1.1 Must Die: The Desync Endgame (Black Hat USA 2025)",
               "https://portswigger.net/research/http1-must-die"),
              ("Linhart, Klein, Heled & Orrin — HTTP Request Smuggling (Watchfire whitepaper, 2005)",
               "https://www.cgisecurity.com/lib/HTTP-Request-Smuggling.pdf")),
    ),
    V(
        id="cache-poisoning", name="Web cache poisoning",
        summary="Unkeyed inputs change a cached response, which is then served to every visitor.",
        cwe=(444, 436, 349), owasp=("A02:2025",), wstg=("WSTG-INPV-17",),
        cvss_range=(6.1, 9.3), default_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:H/A:N", vrt="P2",
        signals=(
            "unkeyed headers (X-Forwarded-Host, X-Forwarded-Scheme, X-Original-URL) reflected in responses",
            "cache indicators: Age, X-Cache: hit, CF-Cache-Status, Cache-Control: public",
            "unkeyed query parameters or parameter cloaking (;param=, utm_ params)",
            "fat GET requests / normalisation differences between cache and origin",
        ),
        confirm="ALWAYS add a unique cache-buster parameter so only your own cache key is poisoned. Never "
                "poison a cache entry that real users can receive.",
        remediation="Include every input that affects the response in the cache key, or strip it at the "
                    "edge; avoid reflecting forwarding headers; cache only static, public content.",
        chains_with=("xss", "open-redirect"),
        refs=(("PortSwigger Academy — Web cache poisoning", PS + "web-cache-poisoning"),
              ("James Kettle — Practical Web Cache Poisoning (Black Hat USA 2018)",
               "https://portswigger.net/research/practical-web-cache-poisoning"),
              ("James Kettle — Web Cache Entanglement (Black Hat USA 2020)",
               "https://portswigger.net/research/web-cache-entanglement")),
    ),
    V(
        id="cache-deception", name="Web cache deception",
        summary="A private, authenticated page is cached under a static-looking URL and served to others.",
        cwe=(525, 524), owasp=("A02:2025",), wstg=("WSTG-ATHN-06",),
        cvss_range=(5.3, 8.1), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", vrt="P2",
        signals=(
            "/account/profile/x.css (or ;.css, %0A.css, /..%2f) returns the private page",
            "that response is cached (Age / X-Cache: hit) without authentication",
            "path-delimiter or normalisation differences between CDN and origin",
        ),
        paths=("/account", "/profile", "/settings", "/dashboard", "/me"),
        confirm="Use YOUR OWN account and a unique random path so nothing real is cached; fetch it "
                "unauthenticated to prove caching.",
        remediation="Cache by Content-Type and explicit Cache-Control, not by URL extension; send "
                    "Cache-Control: no-store on private pages; align CDN and origin path parsing.",
        chains_with=("info-disclosure", "ato"),
        refs=(("PortSwigger Academy — Web cache deception", PS + "web-cache-deception"),
              ("Omer Gil — Web Cache Deception Attack (Black Hat USA 2017)",
               "https://www.blackhat.com/docs/us-17/wednesday/us-17-Gil-Web-Cache-Deception-Attack-wp.pdf"),
              ("Mirheidari et al. — Cached and Confused: Web Cache Deception in the Wild (USENIX Security 2020)",
               "https://arxiv.org/abs/1912.10190")),
    ),
    V(
        id="host-header", name="Host header injection",
        summary="The application trusts the Host / X-Forwarded-Host header to build links or route requests.",
        cwe=(644, 20), owasp=("A02:2025",), wstg=("WSTG-INPV-17",),
        cvss_range=(5.3, 8.8), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N", vrt="P3",
        signals=(
            "password-reset emails use the supplied Host in the link",
            "absolute URLs / redirects reflect X-Forwarded-Host",
            "routing-based SSRF: a different Host reaches internal virtual hosts",
        ),
        paths=("/reset", "/forgot", "/password"),
        confirm="Trigger a reset for YOUR account with a Host you control and show the poisoned link.",
        remediation="Build absolute URLs from configuration; validate Host against an allow-list; ignore "
                    "X-Forwarded-* unless set by a trusted proxy.",
        chains_with=("ato", "cache-poisoning", "ssrf"),
        refs=(("PortSwigger Academy — HTTP Host header attacks", PS + "host-header"),
              ("James Kettle — Practical HTTP Host header attacks (2013)",
               "https://www.skeletonscribe.net/2013/05/practical-http-host-header-attacks.html")),
    ),
    V(
        id="subdomain-takeover", name="Subdomain takeover",
        summary="A DNS record points at a deprovisioned third-party resource that an attacker can claim.",
        cwe=(350, 672), owasp=("A02:2025",), owasp_api=("API9:2023",), wstg=("WSTG-CONF-10",),
        cvss_range=(5.4, 9.3), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N", vrt="P2",
        signals=(
            "CNAME to a cloud service returning a provider 'no such bucket / app / site' fingerprint",
            "dangling NS delegations",
            "NXDOMAIN CNAME targets",
        ),
        confirm="Claim the resource and serve a harmless, unlisted proof page (e.g. a random-token HTML "
                "comment) — never serve content to real users, and release it after the report.",
        remediation="Remove DNS records before deprovisioning resources; continuously monitor for dangling "
                    "CNAMEs; use provider domain-verification features.",
        chains_with=("xss", "oauth", "cors"),
        refs=(("OWASP WSTG — Test for Subdomain Takeover", WSTG + "02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover"),
              ("Liu, Hao, Wang & Wang — All Your DNS Records Point to Us (ACM CCS 2016)",
               "https://dl.acm.org/doi/10.1145/2976749.2978387"),
              ("can-i-take-over-xyz (community fingerprint list)", "https://github.com/EdOverflow/can-i-take-over-xyz")),
    ),
    V(
        id="info-disclosure", name="Sensitive information disclosure",
        summary="The application exposes data, internals or debug output an attacker can use.",
        cwe=(200, 209, 538, 215), owasp=("A02:2025", "A10:2025"), owasp_api=("API3:2023",), wstg=("WSTG-INFO-05", "WSTG-ERRH-01"),
        cvss_range=(3.7, 7.5), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", vrt="P4",
        signals=(
            "stack traces, framework debug pages, verbose errors",
            "exposed .git / .env / backup files / source maps",
            "internal hostnames, IPs or software versions in headers or bodies",
            "API responses returning more fields than the UI needs",
        ),
        paths=("/.git/", "/.env", "/debug", "/actuator", "/server-status", "/phpinfo.php", "/.DS_Store", ".map"),
        confirm="Show the exposure and its concrete risk; do not download full repositories or databases.",
        remediation="Disable debug modes in production; generic error pages; block VCS/backup paths at the "
                    "edge; minimise API responses.",
        chains_with=("auth-bypass", "rce"),
        refs=(("PortSwigger Academy — Information disclosure", PS + "information-disclosure"),
              ("OWASP Error Handling Cheat Sheet", CS + "Error_Handling_Cheat_Sheet.html")),
    ),
    V(
        id="secrets-exposure", name="Exposed secrets / credentials",
        summary="API keys, tokens or private keys are shipped to clients or exposed in public files.",
        cwe=(798, 312, 522), owasp=("A04:2025", "A02:2025"), wstg=("WSTG-INFO-05",),
        cvss_range=(5.3, 9.8), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", vrt="P2",
        signals=(
            "provider-prefixed keys (AKIA…, ghp_…, sk_live_…, xox…) in JS bundles or source maps",
            "high-entropy strings assigned to secret-like variable names",
            "private key blocks or service-account JSON in public paths",
        ),
        paths=(".js", ".map", "/config", "/env", "/settings.json"),
        confirm="Validate a key only with a read-only identity call (e.g. AWS sts:GetCallerIdentity) — never "
                "use it to read data, and report it immediately.",
        remediation="Revoke and rotate the credential first; move secrets server-side; add secret scanning "
                    "to CI and pre-commit.",
        chains_with=("cloud", "ato", "rce"),
        refs=(("Meli, McNiece & Reaves — How Bad Can It Git? Characterizing Secret Leakage in Public GitHub Repositories (NDSS 2019)",
               "https://www.ndss-symposium.org/ndss-paper/how-bad-can-it-git-characterizing-secret-leakage-in-public-github-repositories/"),
              ("OWASP Secrets Management Cheat Sheet", CS + "Secrets_Management_Cheat_Sheet.html")),
    ),
    V(
        id="misconfig", name="Security misconfiguration",
        summary="Missing hardening: security headers, defaults, verbose services, unnecessary features.",
        cwe=(16, 693, 1188), owasp=("A02:2025",), owasp_api=("API8:2023",), wstg=("WSTG-CONF-07", "WSTG-CONF-12"),
        cvss_range=(0.0, 5.3), default_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", vrt="P5",
        signals=(
            "missing HSTS / CSP / X-Content-Type-Options / Referrer-Policy",
            "default credentials or sample apps",
            "directory listing, server-status, management endpoints",
        ),
        confirm="Most header-only findings are informational on bug bounty programs — report them only with "
                "a demonstrated exploit path.",
        remediation="Automated, repeatable hardening (baseline configs, header middleware, IaC policy checks).",
        chains_with=("xss", "clickjacking", "info-disclosure"),
        refs=(("OWASP HTTP Headers Cheat Sheet", CS + "HTTP_Headers_Cheat_Sheet.html"),
              ("OWASP Secure Headers Project", "https://owasp.org/www-project-secure-headers/")),
    ),
    V(
        id="cloud", name="Cloud storage & metadata exposure",
        summary="Public buckets, open databases, or reachable instance-metadata credentials.",
        cwe=(284, 732, 200), owasp=("A01:2025", "A02:2025"), wstg=("WSTG-CONF-11",),
        cvss_range=(5.3, 9.8), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", vrt="P2",
        signals=(
            "S3 / GCS / Azure Blob listing enabled or writable",
            "Firebase rules allowing unauthenticated read/write",
            "IMDSv1 reachable via SSRF (169.254.169.254)",
            "exposed Elasticsearch / Kibana / Mongo / Redis without auth",
        ),
        confirm="List object names only to prove exposure; do not download customer files. For write access, "
                "upload one harmless uniquely named file and delete it.",
        remediation="Block public access at the account level; least-privilege IAM; enforce IMDSv2; "
                    "authentication on every data store; continuous CSPM.",
        chains_with=("secrets-exposure", "rce"),
        refs=(("OWASP WSTG — Test Cloud Storage",
               WSTG + "02-Configuration_and_Deployment_Management_Testing/11-Test_Cloud_Storage"),
              ("AWS — Use IMDSv2", "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html")),
    ),
    V(
        id="tls", name="Transport security weaknesses",
        summary="Invalid, expired or weak TLS, or missing HTTPS enforcement.",
        cwe=(319, 295, 326), owasp=("A04:2025",), wstg=("WSTG-CRYP-01",),
        cvss_range=(3.1, 7.4), default_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N", vrt="P4",
        signals=(
            "certificate invalid, expired, or for the wrong host",
            "HTTP served without redirect to HTTPS; no HSTS",
            "legacy protocol versions (TLS 1.0/1.1) or weak ciphers",
        ),
        confirm="Record the handshake details; no active attack needed.",
        remediation="TLS 1.2+ only with modern ciphers; automated certificate renewal; HSTS with preload.",
        chains_with=("session",),
        refs=(("OWASP Transport Layer Security Cheat Sheet", CS + "Transport_Layer_Security_Cheat_Sheet.html"),
              ("Mozilla Server Side TLS Guidelines", "https://wiki.mozilla.org/Security/Server_Side_TLS")),
    ),
]
