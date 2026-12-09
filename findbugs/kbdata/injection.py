"""Injection-family classes: untrusted data interpreted as code or query."""

from findbugs.kb import CS, PS, WSTG, VulnClass as V

CLASSES = [
    V(
        id="sqli", name="SQL injection",
        summary="Untrusted input is concatenated into a SQL query, letting an attacker change its logic.",
        cwe=(89,), owasp=("A05:2025",), owasp_api=("API8:2023",), wstg=("WSTG-INPV-05",),
        cvss_range=(7.0, 10.0), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", vrt="P1",
        signals=(
            "database error text after a single or double quote",
            "boolean differential: AND 1=1 vs AND 1=2 changes the response",
            "time differential: SLEEP()/pg_sleep()/WAITFOR DELAY adds predictable latency",
            "ORDER BY / UNION column-count probing changes behaviour",
            "out-of-band DNS/HTTP interaction triggered from a DB function",
        ),
        params=("id", "uid", "sort", "order", "orderby", "sortby", "filter", "where", "search", "q",
                "query", "category", "cat", "item", "product", "page_id", "report", "column", "table", "fields"),
        paths=("/search", "/report", "/export", "/filter"),
        confirm="Prefer a boolean or time differential repeated 3+ times against a control. Never run "
                "stacked or destructive statements (DROP/UPDATE/DELETE); read only the DB version or a "
                "constant to prove control of the query.",
        remediation="Parameterised queries / prepared statements everywhere; allow-list identifiers "
                    "(ORDER BY columns) because they cannot be parameterised; least-privilege DB accounts.",
        chains_with=("info-disclosure", "auth-bypass", "rce"),
        refs=(("PortSwigger Academy — SQL injection", PS + "sql-injection"),
              ("OWASP SQL Injection Prevention Cheat Sheet", CS + "SQL_Injection_Prevention_Cheat_Sheet.html"),
              ("Halfond, Viegas & Orso — A Classification of SQL Injection Attacks and Countermeasures (ISSSE 2006)",
               "https://www.cc.gatech.edu/fac/Alex.Orso/papers/halfond.viegas.orso.ISSSE06.pdf")),
    ),
    V(
        id="nosqli", name="NoSQL injection",
        summary="Operator or JavaScript injection into document-database queries (e.g. {\"$ne\": null}).",
        cwe=(943,), owasp=("A05:2025",), owasp_api=("API8:2023",), wstg=("WSTG-INPV-05.6",),
        cvss_range=(6.5, 9.8), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", vrt="P2",
        signals=(
            "JSON bodies accept objects where strings are expected (user[$ne]=x)",
            "login succeeds with {\"password\": {\"$ne\": null}}",
            "$where / $regex operators change result sets",
            "MongoDB / Mongoose error messages",
        ),
        params=("user", "username", "password", "email", "filter", "query", "where", "find", "selector"),
        paths=("/login", "/api/users", "/search"),
        confirm="Compare results for a value vs the same field as an operator object; use $regex prefix "
                "differentials instead of dumping data.",
        remediation="Cast inputs to their expected primitive types, reject keys beginning with '$' or "
                    "containing '.', validate with a schema, never pass user input to $where.",
        chains_with=("auth-bypass", "info-disclosure"),
        refs=(("PortSwigger Academy — NoSQL injection", PS + "nosql-injection"),
              ("OWASP WSTG — Testing for NoSQL Injection",
               WSTG + "07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection")),
    ),
    V(
        id="ssti", name="Server-side template injection",
        summary="User input is evaluated by a server-side template engine, frequently leading to code execution.",
        cwe=(1336, 94), owasp=("A05:2025",), wstg=("WSTG-INPV-18",),
        cvss_range=(8.0, 10.0), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", vrt="P1",
        signals=(
            "{{7*7}} or ${7*7} renders as 49",
            "{{7*'7'}} distinguishes Jinja2 (7777777) from Twig (49)",
            "template engine error messages (Jinja2, Twig, Freemarker, Velocity, ERB, Handlebars)",
            "user-editable email / PDF / notification templates",
        ),
        params=("template", "tpl", "name", "message", "preview", "subject", "greeting", "content", "layout"),
        paths=("/preview", "/template", "/email", "/render"),
        confirm="Prove evaluation with arithmetic that yields a unique number (1337*1337) and identify the "
                "engine. Stop before code execution unless the program explicitly wants an RCE PoC — then "
                "run only `id` or `whoami`.",
        remediation="Never build templates from user input; pass data as context variables; use sandboxed "
                    "or logic-less engines for user-customisable content.",
        chains_with=("rce", "info-disclosure"),
        refs=(("PortSwigger Academy — Server-side template injection", PS + "server-side-template-injection"),
              ("James Kettle — Server-Side Template Injection: RCE for the Modern Web App (Black Hat USA 2015)",
               "https://portswigger.net/research/server-side-template-injection")),
    ),
    V(
        id="rce", name="Remote code / OS command execution",
        summary="Attacker input reaches a shell, interpreter or code-evaluation sink on the server.",
        cwe=(78, 77, 94), owasp=("A05:2025",), wstg=("WSTG-INPV-12",),
        cvss_range=(9.0, 10.0), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", vrt="P1",
        signals=(
            "parameters passed to system utilities (ping, nslookup, convert, ffmpeg, git, wkhtmltopdf)",
            "shell metacharacters (; | & $() backticks) change timing or output",
            "out-of-band DNS lookup of a unique subdomain you control",
            "eval()-style sinks in Node, Python, PHP or Ruby",
        ),
        params=("cmd", "exec", "command", "execute", "ping", "host", "ip", "daemon", "process", "run",
                "cli", "code", "eval", "func", "arg"),
        paths=("/ping", "/exec", "/debug", "/admin/tools", "/diagnostic", "/healthcheck"),
        confirm="Confirm with a time delay (sleep 5) or an out-of-band DNS callback to a host you control. "
                "Only run harmless identity commands (id, whoami, hostname). Never read secrets, pivot, or persist.",
        remediation="Avoid shelling out; call language APIs with argument arrays (no shell); strict allow-lists; "
                    "run services with least privilege in a sandbox.",
        chains_with=(),
        refs=(("PortSwigger Academy — OS command injection", PS + "os-command-injection"),
              ("OWASP OS Command Injection Defense Cheat Sheet", CS + "OS_Command_Injection_Defense_Cheat_Sheet.html")),
    ),
    V(
        id="deserialization", name="Insecure deserialization",
        summary="Untrusted serialized objects are deserialised, triggering gadget chains (often RCE).",
        cwe=(502,), owasp=("A08:2025",), wstg=("WSTG-INPV-11",),
        cvss_range=(8.1, 10.0), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", vrt="P1",
        signals=(
            "Java serialized data: base64 rO0AB… or hex AC ED 00 05",
            "PHP serialized objects (O:8:\"stdClass\":…) in cookies or parameters",
            ".NET ViewState without MAC; BinaryFormatter or Json.NET TypeNameHandling",
            "Python pickle or Ruby Marshal blobs",
            "a DNS-only gadget (e.g. URLDNS) confirms deserialisation without executing code",
        ),
        params=("data", "state", "object", "session", "viewstate", "__viewstate", "token", "payload", "serialized"),
        confirm="Use a DNS-only probe gadget to prove attacker data is deserialised without executing code.",
        remediation="Never deserialise untrusted data with native formats; use data-only formats (JSON) with "
                    "schema validation; sign and verify any serialized state; use look-ahead class allow-lists.",
        chains_with=("rce",),
        refs=(("PortSwigger Academy — Insecure deserialization", PS + "deserialization"),
              ("OWASP Deserialization Cheat Sheet", CS + "Deserialization_Cheat_Sheet.html"),
              ("Frohoff & Lawrence — Marshalling Pickles (AppSecCali 2015)",
               "https://frohoff.github.io/appseccali-marshalling-pickles/")),
    ),
    V(
        id="xxe", name="XML external entity injection",
        summary="An XML parser resolves attacker-defined external entities (file read, SSRF, sometimes RCE).",
        cwe=(611, 827), owasp=("A02:2025",), owasp_api=("API8:2023",), wstg=("WSTG-INPV-07",),
        cvss_range=(6.5, 9.1), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", vrt="P2",
        signals=(
            "endpoints accepting XML: SOAP, SAML, RSS, SVG, DOCX/XLSX/ODT uploads",
            "switching Content-Type from JSON to application/xml is still parsed",
            "a <!DOCTYPE> internal entity is expanded in the response",
            "out-of-band interaction from an external entity (blind XXE)",
        ),
        params=("xml", "soap", "data", "feed", "svg"),
        paths=("/soap", "/xml", "/saml", "/wsdl", "/rss", "/upload"),
        confirm="Prove resolution with an out-of-band HTTP/DNS callback or a harmless file such as "
                "/etc/hostname. Never use billion-laughs style expansion (that is a DoS).",
        remediation="Disable DTDs and external entities in every XML parser (per-language settings in the "
                    "OWASP cheat sheet); prefer JSON; keep XML libraries patched.",
        chains_with=("ssrf", "info-disclosure"),
        refs=(("PortSwigger Academy — XXE injection", PS + "xxe"),
              ("OWASP XML External Entity Prevention Cheat Sheet", CS + "XML_External_Entity_Prevention_Cheat_Sheet.html")),
    ),
    V(
        id="lfi", name="Path traversal / local file inclusion",
        summary="File paths built from user input let an attacker read (or include) arbitrary files.",
        cwe=(22, 98), owasp=("A01:2025",), wstg=("WSTG-ATHZ-01",),
        cvss_range=(5.3, 9.8), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", vrt="P2",
        signals=(
            "../ sequences (and encodings ..%2f, ..%252f, ....//) change which file is served",
            "absolute paths are accepted (/etc/hostname, C:\\Windows\\win.ini)",
            "PHP wrappers (php://filter) in include parameters",
            "download / export endpoints taking a filename",
        ),
        params=("file", "filename", "path", "page", "template", "include", "doc", "document", "folder",
                "dir", "download", "load", "read", "view", "img", "image", "lang", "locale"),
        paths=("/download", "/file", "/static", "/export", "/view"),
        confirm="Read a harmless world-readable file (/etc/hostname, win.ini) to prove traversal; never pull "
                "credentials, keys or application secrets.",
        remediation="Map user choices to server-side IDs rather than paths; canonicalise and verify the path "
                    "stays inside an allowed base directory; least privilege for the service account.",
        chains_with=("rce", "info-disclosure"),
        refs=(("PortSwigger Academy — Path traversal", PS + "file-path-traversal"),
              ("OWASP WSTG — Testing Directory Traversal File Include",
               WSTG + "05-Authorization_Testing/01-Testing_Directory_Traversal_File_Include")),
    ),
    V(
        id="crlf", name="CRLF / HTTP header injection",
        summary="CR/LF characters in input split HTTP headers (response splitting, header or cookie injection).",
        cwe=(93, 113), owasp=("A05:2025",), wstg=("WSTG-INPV-15",),
        cvss_range=(4.3, 6.1), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", vrt="P4",
        signals=(
            "%0d%0a in a parameter creates a new response header",
            "a redirect Location header built from user input",
            "Set-Cookie injected through a parameter",
        ),
        params=("url", "redirect", "lang", "next", "return", "header"),
        confirm="Inject a benign custom header (X-CFB-Probe: 1) and observe it in the response.",
        remediation="Reject CR and LF in any value placed into headers; use framework header APIs that validate.",
        chains_with=("xss", "cache-poisoning", "session"),
        refs=(("OWASP — CRLF Injection", "https://owasp.org/www-community/vulnerabilities/CRLF_Injection"),),
    ),
    V(
        id="ldap", name="LDAP injection",
        summary="Input is placed into an LDAP filter, letting an attacker alter directory queries.",
        cwe=(90,), owasp=("A05:2025",), wstg=("WSTG-INPV-06",),
        cvss_range=(5.3, 9.8), default_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", vrt="P2",
        signals=(
            "a '*' wildcard in a username field returns many or any user",
            "filter metacharacters ( ) & | change results or cause errors",
            "LDAP/ActiveDirectory error strings",
        ),
        params=("user", "username", "uid", "cn", "dn", "filter", "search"),
        paths=("/ldap", "/directory", "/login"),
        confirm="Use a wildcard or always-true filter differential; do not enumerate the directory.",
        remediation="Escape filter values per RFC 4515; use parameterised LDAP APIs; least-privilege bind accounts.",
        chains_with=("auth-bypass", "info-disclosure"),
        refs=(("OWASP LDAP Injection Prevention Cheat Sheet", CS + "LDAP_Injection_Prevention_Cheat_Sheet.html"),),
    ),
]
