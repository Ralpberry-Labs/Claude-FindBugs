"""Access-control classes: the #1 category in OWASP Top 10:2025 (A01)."""

from findbugs.kb import CS, PS, VulnClass as V

CLASSES = [
    V(
        id="idor", name="IDOR / broken object level authorisation",
        summary="The server returns or changes an object without checking that the caller may access it.",
        cwe=(639, 284, 863), owasp=("A01:2025",), owasp_api=("API1:2023",), wstg=("WSTG-ATHZ-04",),
        cvss_range=(6.5, 9.1), default_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", vrt="P2",
        signals=(
            "object identifiers in paths, params, bodies or headers (numeric, UUID, slug, filename)",
            "swapping the ID for another account's returns 200 with their data",
            "read is checked but write/delete on the same object is not (or vice versa)",
            "identifiers leaked elsewhere: UUIDs in public pages, sequential invoice numbers",
        ),
        params=("id", "user_id", "userid", "uid", "account", "account_id", "order", "order_id", "invoice",
                "invoice_id", "doc_id", "file_id", "profile", "member", "customer", "org", "org_id",
                "team_id", "ticket", "project_id"),
        paths=("/api/", "/users/", "/accounts/", "/orders/", "/invoices/", "/documents/"),
        confirm="Use TWO accounts you own (A and B) and show A can read or modify B's object. Never touch "
                "real customers' data beyond the single record needed to prove it.",
        remediation="Enforce object-level authorisation server-side on every request (a policy check that "
                    "this subject may act on this object). Unguessable IDs are defence in depth only.",
        chains_with=("ato", "info-disclosure", "mass-assignment"),
        refs=(("PortSwigger Academy — IDOR", PS + "access-control/idor"),
              ("OWASP API1:2023 Broken Object Level Authorization",
               "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"),
              ("OWASP Authorization Cheat Sheet", CS + "Authorization_Cheat_Sheet.html")),
    ),
    V(
        id="bfla", name="Broken function level authorisation / privilege escalation",
        summary="Low-privilege users can invoke admin or other-role functions.",
        cwe=(285, 269), owasp=("A01:2025",), owasp_api=("API5:2023",), wstg=("WSTG-ATHZ-02", "WSTG-ATHZ-03"),
        cvss_range=(6.5, 9.9), default_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", vrt="P1",
        signals=(
            "admin endpoints discoverable in JS bundles, source maps or API specs",
            "changing the HTTP method (GET to PUT/DELETE) skips the check",
            "role / isAdmin flags accepted from the client",
            "the UI hides a button but the API never checks the role",
        ),
        params=("role", "admin", "is_admin", "isadmin", "permission", "privilege", "group", "scope"),
        paths=("/admin", "/internal", "/manage", "/api/admin", "/staff", "/v1/admin", "/backoffice"),
        confirm="Replay an admin request (captured from your own admin test account or the spec) with a "
                "low-privilege session that you own.",
        remediation="Deny by default; centralise role/permission checks on every handler; never rely on hidden UI.",
        chains_with=("ato", "rce"),
        refs=(("OWASP API5:2023 Broken Function Level Authorization",
               "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"),
              ("PortSwigger Academy — Access control", PS + "access-control")),
    ),
    V(
        id="mass-assignment", name="Mass assignment / broken object property level authorisation",
        summary="The API binds client-supplied properties it should not (role, balance, verified, owner_id).",
        cwe=(915, 213), owasp=("A01:2025",), owasp_api=("API3:2023",), wstg=("WSTG-INPV-20",),
        cvss_range=(5.4, 8.8), default_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N", vrt="P2",
        signals=(
            "responses expose properties the client can echo back in PUT/PATCH",
            "adding role / isAdmin / credits / email_verified to a request changes state",
            "excessive data exposure: the API returns fields the UI never shows",
        ),
        params=("role", "is_admin", "verified", "balance", "credits", "owner_id", "plan", "status", "tier"),
        paths=("/api/users/me", "/profile", "/settings", "/account"),
        confirm="On your own account, add one privileged property and show it persisted (then revert it).",
        remediation="Bind requests to explicit DTOs / allow-listed fields; separate read and write models; "
                    "never return internal properties.",
        chains_with=("bfla", "idor"),
        refs=(("OWASP API3:2023 Broken Object Property Level Authorization",
               "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"),
              ("OWASP Mass Assignment Cheat Sheet", CS + "Mass_Assignment_Cheat_Sheet.html")),
    ),
    V(
        id="auth-bypass", name="Authentication bypass",
        summary="A flaw lets an attacker reach authenticated functionality without valid credentials.",
        cwe=(287, 306, 288), owasp=("A07:2025",), owasp_api=("API2:2023",), wstg=("WSTG-ATHN-04",),
        cvss_range=(7.5, 9.8), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", vrt="P1",
        signals=(
            "endpoints that work with the session cookie removed",
            "path normalisation tricks reach protected routes (/admin;/, /%2e/admin, /ADMIN)",
            "trusting X-Original-URL / X-Rewrite-URL / X-Forwarded-For for access decisions",
            "response manipulation: client-side flags decide login success",
        ),
        paths=("/admin", "/login", "/internal", "/api/private", "/actuator", "/manage"),
        confirm="Show a protected response retrieved with no credentials (or with your own low-privilege "
                "account) and diff it against the unauthenticated error.",
        remediation="Enforce authentication centrally (middleware) before routing; normalise paths before "
                    "authorisation; never trust client-controlled routing headers.",
        chains_with=("bfla", "idor", "info-disclosure"),
        refs=(("PortSwigger Academy — Authentication vulnerabilities", PS + "authentication"),
              ("OWASP Authentication Cheat Sheet", CS + "Authentication_Cheat_Sheet.html")),
    ),
]
