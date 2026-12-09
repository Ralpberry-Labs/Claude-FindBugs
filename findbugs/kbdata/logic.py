"""Logic, concurrency, modern-API and AI/LLM classes."""

from findbugs.kb import CS, PS, WSTG, VulnClass as V

CLASSES = [
    V(
        id="business-logic", name="Business logic flaw",
        summary="The application's intended workflow can be abused in ways its developers did not anticipate.",
        cwe=(840, 841), owasp=("A06:2025",), owasp_api=("API6:2023",), wstg=("WSTG-BUSL-01", "WSTG-BUSL-06"),
        cvss_range=(3.1, 9.8), default_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N", vrt="P3",
        signals=(
            "negative or fractional quantities / prices accepted",
            "steps of a multi-stage flow can be skipped or reordered",
            "discounts, coupons or referral credit stack or repeat",
            "client-side values trusted for price, plan, limits or eligibility",
        ),
        params=("price", "amount", "quantity", "qty", "total", "discount", "coupon", "promo", "step", "plan"),
        paths=("/checkout", "/cart", "/coupon", "/transfer", "/subscribe", "/upgrade", "/refund"),
        confirm="Demonstrate the logical outcome on YOUR account with the smallest possible value, then "
                "reverse or cancel it. Never cause real financial loss.",
        remediation="Server-side enforcement of every business invariant (state machines, signed prices, "
                    "idempotency keys); threat-model flows, not just endpoints.",
        chains_with=("race-condition",),
        refs=(("PortSwigger Academy — Business logic vulnerabilities", PS + "logic-flaws"),
              ("OWASP WSTG — Business Logic Testing", WSTG + "10-Business_Logic_Testing/README")),
    ),
    V(
        id="race-condition", name="Race condition / TOCTOU",
        summary="Concurrent requests hit a window between check and use (limit overrun, double spend, state confusion).",
        cwe=(362, 367), owasp=("A06:2025",), owasp_api=("API6:2023",), wstg=("WSTG-BUSL-07",),
        cvss_range=(5.3, 8.1), default_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N", vrt="P3",
        signals=(
            "one-time actions (coupon, gift card, invite, vote, withdrawal) applied more than once",
            "single-packet attack (HTTP/2) or last-byte sync collapses timing windows",
            "multi-step state machines with brief privileged sub-states",
        ),
        paths=("/redeem", "/coupon", "/transfer", "/withdraw", "/vote", "/invite", "/verify"),
        confirm="Use the smallest burst that shows the effect (e.g. 2–20 parallel requests on YOUR account) — "
                "this is a timing test, not a load test.",
        remediation="Atomic database operations, row locks or unique constraints; idempotency keys; "
                    "move the check and the write into one transaction.",
        chains_with=("business-logic",),
        refs=(("PortSwigger Academy — Race conditions", PS + "race-conditions"),
              ("James Kettle — Smashing the State Machine: The True Potential of Web Race Conditions (Black Hat USA 2023)",
               "https://portswigger.net/research/smashing-the-state-machine")),
    ),
    V(
        id="graphql", name="GraphQL abuse",
        summary="Introspection, batching, missing per-resolver authorisation, or injection through GraphQL.",
        cwe=(200, 285, 770), owasp=("A01:2025", "A02:2025"), owasp_api=("API1:2023", "API3:2023", "API4:2023"),
        wstg=("WSTG-APIT-01",),
        cvss_range=(5.3, 9.1), default_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", vrt="P3",
        signals=(
            "introspection enabled (__schema / __type) or field suggestions leaking the schema",
            "alias or array batching bypasses rate limits (many login attempts in one request)",
            "resolvers return objects without per-object authorisation (IDOR via node(id:))",
            "injection through resolver arguments into SQL / NoSQL / OS sinks",
        ),
        paths=("/graphql", "/gql", "/graphiql", "/api/graphql", "/v1/graphql", "/playground"),
        confirm="Introspection or a single cross-account object read with YOUR two accounts. Do not send "
                "deeply nested or circular queries (that is a DoS).",
        remediation="Disable introspection and suggestions in production; per-resolver authorisation; "
                    "query depth / cost limits; persisted queries.",
        chains_with=("idor", "info-disclosure", "sqli"),
        refs=(("PortSwigger Academy — GraphQL API vulnerabilities", PS + "graphql"),
              ("OWASP GraphQL Cheat Sheet", CS + "GraphQL_Cheat_Sheet.html")),
    ),
    V(
        id="file-upload", name="Unrestricted file upload",
        summary="Uploaded files are stored or served in a way that executes code or attacks other users.",
        cwe=(434, 646), owasp=("A06:2025", "A05:2025"), wstg=("WSTG-BUSL-08", "WSTG-BUSL-09"),
        cvss_range=(5.4, 10.0), default_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", vrt="P1",
        signals=(
            "server-executable extensions accepted (.php, .jsp, .aspx, .phtml)",
            "SVG / HTML uploads served inline from the main origin (stored XSS)",
            "extension vs magic-byte vs Content-Type mismatch; double extensions; trailing dots",
            "filename used in the storage path (path traversal)",
        ),
        params=("file", "upload", "avatar", "image", "attachment", "document", "photo"),
        paths=("/upload", "/avatar", "/import", "/attachments", "/media"),
        confirm="Upload a harmless file that proves execution or inline rendering (e.g. a script that only "
                "prints a unique string) and delete it afterwards.",
        remediation="Allow-list extensions and verify content; rename to random IDs; store outside the web "
                    "root or on a separate sandbox domain; Content-Disposition: attachment.",
        chains_with=("rce", "xss", "lfi"),
        refs=(("PortSwigger Academy — File upload vulnerabilities", PS + "file-upload"),
              ("OWASP File Upload Cheat Sheet", CS + "File_Upload_Cheat_Sheet.html")),
    ),
    V(
        id="llm-prompt-injection", name="LLM prompt injection",
        summary="Untrusted text (direct or via retrieved content) overrides an AI feature's instructions.",
        cwe=(1427, 77), owasp=("A05:2025",), owasp_llm=("LLM01:2025", "LLM07:2025"),
        cvss_range=(4.3, 9.1), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", vrt="P2",
        signals=(
            "chat, summariser, search or agent features that read user-supplied or third-party content",
            "indirect injection: instructions hidden in pages, emails, PDFs or tickets the model ingests",
            "system-prompt leakage on request (LLM07)",
            "model output rendered as HTML/Markdown (image-URL exfiltration, XSS — LLM05)",
        ),
        params=("prompt", "message", "question", "input", "query", "instructions", "context"),
        paths=("/chat", "/assistant", "/ai", "/copilot", "/completions", "/agent", "/summarize"),
        confirm="Show the model following an injected, harmless instruction (e.g. replying with a unique "
                "token) and the concrete impact path. Never exfiltrate other users' data.",
        remediation="Treat model output as untrusted; separate instructions from data; least-privilege "
                    "tools with human approval for side effects; output encoding; egress allow-lists.",
        chains_with=("llm-excessive-agency", "xss", "info-disclosure"),
        refs=(("OWASP Top 10 for LLM Applications 2025", "https://genai.owasp.org/llm-top-10/"),
              ("Greshake et al. — Not What You've Signed Up For: Compromising Real-World LLM-Integrated "
               "Applications with Indirect Prompt Injection (AISec 2023)", "https://arxiv.org/abs/2302.12173"),
              ("Perez & Ribeiro — Ignore Previous Prompt: Attack Techniques for Language Models (2022)",
               "https://arxiv.org/abs/2211.09527")),
        tags=("ai", "llm"),
    ),
    V(
        id="llm-excessive-agency", name="LLM excessive agency / insecure tool use",
        summary="An AI agent's tools or permissions let injected instructions cause real side effects.",
        cwe=(250, 862), owasp=("A01:2025", "A06:2025"), owasp_llm=("LLM06:2025", "LLM05:2025"),
        cvss_range=(6.5, 9.8), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N", vrt="P1",
        signals=(
            "agent can send email, make purchases, call internal APIs or run code",
            "tool calls executed without user confirmation",
            "tools run with the platform's privileges rather than the end user's",
            "retrieval (RAG) from sources attackers can write to (LLM08)",
        ),
        paths=("/agent", "/assistant", "/actions", "/tools", "/mcp"),
        confirm="Make the agent take one harmless, reversible action on YOUR account via injected content.",
        remediation="Least-privilege, user-scoped tool credentials; human approval for side effects; "
                    "allow-listed actions; log and rate-limit tool use.",
        chains_with=("ssrf", "info-disclosure", "rce"),
        refs=(("OWASP LLM06:2025 Excessive Agency", "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/"),
              ("Debenedetti et al. — AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks "
               "and Defenses for LLM Agents (NeurIPS 2024)", "https://arxiv.org/abs/2406.13352")),
        tags=("ai", "llm", "agents"),
    ),
    V(
        id="supply-chain", name="Software supply chain exposure",
        summary="Dependency confusion, hijackable packages or CDNs, and exposed CI/CD let attackers inject code.",
        cwe=(1357, 829, 494), owasp=("A03:2025", "A08:2025"), owasp_api=("API10:2023",),
        cvss_range=(6.5, 10.0), default_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H", vrt="P1",
        signals=(
            "internal package names leaked in package.json / lockfiles / source maps but unclaimed publicly",
            "scripts loaded from expired domains or abandoned CDN / S3 paths",
            "exposed CI dashboards, runners or build logs with secrets",
            "outdated components with known CVEs (A03:2025 / formerly A06:2021)",
        ),
        paths=("/package.json", "/package-lock.json", "/yarn.lock", "/composer.json", ".map"),
        confirm="For dependency confusion, publish only a NON-functional placeholder that phones home with "
                "the hostname via DNS — and only if the program explicitly allows it.",
        remediation="Scoped/namespaced packages and registry pinning; lockfiles with integrity hashes; "
                    "SRI for third-party scripts; SBOMs and continuous CVE monitoring; harden CI.",
        chains_with=("rce", "secrets-exposure"),
        refs=(("Alex Birsan — Dependency Confusion (2021)",
               "https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610"),
              ("OWASP A03:2025 Software Supply Chain Failures", "https://owasp.org/Top10/2025/"),
              ("Ladisa et al. — SoK: Taxonomy of Attacks on Open-Source Software Supply Chains (IEEE S&P 2023)",
               "https://arxiv.org/abs/2204.04008")),
    ),
    V(
        id="exceptional-conditions", name="Mishandled exceptional conditions",
        summary="Errors, timeouts and edge cases leave the app failing open or leaking state (OWASP A10:2025).",
        cwe=(703, 754, 755, 636), owasp=("A10:2025",), wstg=("WSTG-ERRH-01", "WSTG-ERRH-02"),
        cvss_range=(3.7, 8.1), default_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N", vrt="P4",
        signals=(
            "authorisation checks that fail open when a dependency errors or times out",
            "malformed input (wrong types, huge numbers, unicode, nulls) produces 500s with internals",
            "partial transactions left committed after an error",
        ),
        confirm="Show a single malformed request producing a fail-open or leaking response; never flood.",
        remediation="Fail closed; centralised exception handling; transactional rollbacks; consistent "
                    "generic errors with server-side logging.",
        chains_with=("info-disclosure", "auth-bypass"),
        refs=(("OWASP A10:2025 Mishandling of Exceptional Conditions", "https://owasp.org/Top10/2025/"),
              ("OWASP Error Handling Cheat Sheet", CS + "Error_Handling_Cheat_Sheet.html")),
    ),
    V(
        id="rate-limit", name="Missing rate limiting on sensitive actions",
        summary="Login, OTP, reset or costly endpoints accept unlimited attempts (OWASP API4:2023).",
        cwe=(307, 770, 799), owasp=("A07:2025",), owasp_api=("API4:2023", "API6:2023"), wstg=("WSTG-ATHN-03",),
        cvss_range=(3.7, 7.5), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", vrt="P4",
        signals=(
            "no lockout or throttling after repeated failed logins / OTP attempts",
            "rate limits keyed on spoofable headers (X-Forwarded-For)",
            "SMS / email sending endpoints that can be triggered repeatedly (cost abuse)",
        ),
        paths=("/login", "/otp", "/verify", "/reset", "/sms", "/invite"),
        confirm="Show ~20–30 attempts on YOUR account without throttling. Do NOT brute force or flood; "
                "programs treat volume testing as a DoS.",
        remediation="Per-account and per-IP limits with exponential back-off; CAPTCHA after failures; "
                    "never trust client IP headers for limits.",
        chains_with=("ato", "mfa-bypass"),
        refs=(("OWASP API4:2023 Unrestricted Resource Consumption",
               "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"),
              ("OWASP Credential Stuffing Prevention Cheat Sheet", CS + "Credential_Stuffing_Prevention_Cheat_Sheet.html")),
    ),
]
