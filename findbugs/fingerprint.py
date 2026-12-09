"""Technology fingerprinting from headers, cookies and markup.

Knowing the stack decides which playbooks are worth your time: a Spring Boot
app invites actuator checks, a Next.js app invites middleware/SSRF checks, a
GraphQL endpoint invites introspection and authorisation-per-resolver checks.

Signatures are deliberately conservative — a false "it's Laravel" sends a
hunter down the wrong path, so each needs a distinctive marker.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from findbugs.net import Response


@dataclass(frozen=True)
class Sig:
    tech: str
    category: str
    header: tuple[str, str] | None = None      # (header name, regex)
    cookie: str | None = None                  # cookie-name regex
    body: str | None = None                    # body regex
    version_group: int = 0
    playbooks: tuple[str, ...] = ()


SIGNATURES: list[Sig] = [
    # --- servers / edges
    Sig("nginx", "server", header=("server", r"nginx(?:/([\d.]+))?"), version_group=1),
    Sig("Apache httpd", "server", header=("server", r"Apache(?:/([\d.]+))?"), version_group=1),
    Sig("Microsoft IIS", "server", header=("server", r"Microsoft-IIS(?:/([\d.]+))?"), version_group=1,
        playbooks=("hunt-aspnet",)),
    Sig("Caddy", "server", header=("server", r"Caddy")),
    Sig("Envoy", "proxy", header=("server", r"envoy")),
    Sig("Cloudflare", "cdn", header=("server", r"cloudflare"), playbooks=("hunt-cache",)),
    Sig("Cloudflare", "cdn", header=("cf-ray", r".")),
    Sig("Akamai", "cdn", header=("server", r"AkamaiGHost"), playbooks=("hunt-cache",)),
    Sig("Fastly", "cdn", header=("x-served-by", r"cache-"), playbooks=("hunt-cache",)),
    Sig("Varnish", "cache", header=("via", r"varnish"), playbooks=("hunt-cache",)),
    Sig("Amazon CloudFront", "cdn", header=("x-amz-cf-id", r"."), playbooks=("hunt-cache",)),
    Sig("Amazon S3", "storage", header=("server", r"AmazonS3"), playbooks=("hunt-cloud",)),
    Sig("Google Cloud Storage", "storage", header=("x-goog-generation", r"."), playbooks=("hunt-cloud",)),
    Sig("Azure Blob Storage", "storage", header=("x-ms-blob-type", r"."), playbooks=("hunt-cloud",)),
    Sig("Vercel", "paas", header=("server", r"Vercel")),
    Sig("Netlify", "paas", header=("server", r"Netlify")),
    Sig("Heroku", "paas", header=("via", r"vegur")),
    # --- languages / frameworks
    Sig("PHP", "language", header=("x-powered-by", r"PHP(?:/([\d.]+))?"), version_group=1),
    Sig("PHP", "language", cookie=r"^PHPSESSID$"),
    Sig("ASP.NET", "framework", header=("x-powered-by", r"ASP\.NET"), playbooks=("hunt-aspnet",)),
    Sig("ASP.NET", "framework", header=("x-aspnet-version", r"([\d.]+)"), version_group=1, playbooks=("hunt-aspnet",)),
    Sig("ASP.NET", "framework", cookie=r"^(ASP\.NET_SessionId|\.AspNetCore\.)", playbooks=("hunt-aspnet",)),
    Sig("Express", "framework", header=("x-powered-by", r"Express"), playbooks=("hunt-nodejs", "hunt-prototype-pollution")),
    Sig("Express", "framework", cookie=r"^connect\.sid$", playbooks=("hunt-nodejs",)),
    Sig("Java servlet", "framework", cookie=r"^JSESSIONID$", playbooks=("hunt-deserialization",)),
    Sig("Spring Boot", "framework", body=r"Whitelabel Error Page", playbooks=("hunt-springboot",)),
    Sig("Spring Boot", "framework", header=("x-application-context", r"."), playbooks=("hunt-springboot",)),
    Sig("Django", "framework", cookie=r"^(csrftoken|sessionid)$", playbooks=("hunt-ssti",)),
    Sig("Django", "framework", body=r"csrfmiddlewaretoken"),
    Sig("Flask", "framework", header=("server", r"Werkzeug(?:/([\d.]+))?"), version_group=1, playbooks=("hunt-ssti",)),
    Sig("Ruby on Rails", "framework", cookie=r"^_[a-z0-9_]+_session$", playbooks=("hunt-deserialization",)),
    Sig("Ruby on Rails", "framework", header=("x-runtime", r"^[\d.]+$")),
    Sig("Laravel", "framework", cookie=r"^(laravel_session|XSRF-TOKEN)$", playbooks=("hunt-laravel",)),
    Sig("Next.js", "framework", body=r"__NEXT_DATA__|/_next/static/", playbooks=("hunt-nextjs", "hunt-ssrf", "hunt-cache")),
    Sig("Next.js", "framework", header=("x-powered-by", r"Next\.js"), playbooks=("hunt-nextjs",)),
    Sig("Nuxt", "framework", body=r"__NUXT__|/_nuxt/"),
    Sig("React", "library", body=r"data-reactroot|react-dom"),
    Sig("Angular", "library", body=r"ng-version=\"([\d.]+)\"", version_group=1, playbooks=("hunt-xss",)),
    Sig("AngularJS", "library", body=r"ng-app|angular(?:\.min)?\.js", playbooks=("hunt-xss",)),
    Sig("Vue.js", "library", body=r"data-v-[0-9a-f]{8}|vue(?:\.runtime)?(?:\.min)?\.js"),
    Sig("jQuery", "library", body=r"jquery[.-]?([\d.]+)?(?:\.min)?\.js", version_group=1),
    # --- CMS / platforms
    Sig("WordPress", "cms", body=r"/wp-content/|/wp-includes/", playbooks=("hunt-cms",)),
    Sig("WordPress", "cms", body=r"<meta name=\"generator\" content=\"WordPress ([\d.]+)", version_group=1, playbooks=("hunt-cms",)),
    Sig("Drupal", "cms", header=("x-generator", r"Drupal(?: ([\d.]+))?"), version_group=1, playbooks=("hunt-cms",)),
    Sig("Drupal", "cms", body=r"Drupal\.settings|/sites/default/files/", playbooks=("hunt-cms",)),
    Sig("Joomla", "cms", body=r"/media/jui/|Joomla!", playbooks=("hunt-cms",)),
    Sig("Shopify", "ecommerce", header=("x-shopid", r".")),
    Sig("Magento", "ecommerce", cookie=r"^(frontend|mage-cache-sessid)$"),
    Sig("SharePoint", "platform", header=("microsoftsharepointteamservices", r"([\d.]+)"), version_group=1),
    Sig("Jenkins", "devops", header=("x-jenkins", r"([\d.]+)"), version_group=1, playbooks=("hunt-cicd",)),
    Sig("GitLab", "devops", body=r"gon\.gitlab_url|<meta content=\"GitLab\"", playbooks=("hunt-cicd",)),
    Sig("Grafana", "devops", body=r"grafana-app|window\.grafanaBootData"),
    Sig("Kibana", "devops", header=("kbn-name", r".")),
    Sig("Keycloak", "identity", body=r"/auth/realms/|kc-form-login|keycloak", playbooks=("hunt-oauth",)),
    Sig("Okta", "identity", body=r"okta-sign-in|\.okta\.com", playbooks=("hunt-oauth",)),
    # --- APIs
    Sig("GraphQL", "api", body=r"\"__schema\"|graphiql|GraphQL Playground|\"errors\":\s*\[\s*\{\s*\"message\":\s*\"(?:Must provide query|Syntax Error)", playbooks=("hunt-graphql",)),
    Sig("OpenAPI/Swagger", "api", body=r"swagger-ui|\"openapi\":\s*\"3|\"swagger\":\s*\"2", playbooks=("hunt-api",)),
    Sig("gRPC-Web", "api", header=("content-type", r"application/grpc")),
]


@dataclass
class Tech:
    name: str
    category: str
    version: str = ""
    evidence: str = ""
    playbooks: list[str] = field(default_factory=list)


def _cookie_names(resp: Response) -> list[str]:
    names = []
    for v in resp.header_all("set-cookie"):
        n = v.split("=", 1)[0].strip()
        if n:
            names.append(n)
    return names


def fingerprint(resp: Response) -> list[Tech]:
    found: dict[str, Tech] = {}
    body = resp.text[:300_000] if resp.body else ""
    cookies = _cookie_names(resp)
    for sig in SIGNATURES:
        m = None
        evidence = ""
        if sig.header:
            val = resp.header(sig.header[0])
            if val:
                m = re.search(sig.header[1], val, re.I)
                evidence = f"{sig.header[0]}: {val[:80]}"
        elif sig.cookie:
            for c in cookies:
                m = re.search(sig.cookie, c)
                if m:
                    evidence = f"cookie {c}"
                    break
        elif sig.body and body:
            m = re.search(sig.body, body, re.I)
            if m:
                evidence = f"body: …{m.group(0)[:60]}…"
        if not m:
            continue
        version = ""
        if sig.version_group:
            try:
                version = m.group(sig.version_group) or ""
            except IndexError:
                version = ""
        t = found.get(sig.tech)
        if t is None:
            found[sig.tech] = Tech(sig.tech, sig.category, version, evidence, list(sig.playbooks))
        else:
            t.version = t.version or version
            for pb in sig.playbooks:
                if pb not in t.playbooks:
                    t.playbooks.append(pb)
    return sorted(found.values(), key=lambda t: (t.category, t.name))


_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def page_title(resp: Response) -> str:
    m = _TITLE.search(resp.text[:200_000]) if resp.body else None
    if not m:
        return ""
    import html

    return re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()[:120]
