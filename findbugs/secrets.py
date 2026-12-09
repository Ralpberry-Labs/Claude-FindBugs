"""Secret detection with mandatory redaction.

Finds credentials accidentally shipped in JavaScript bundles, source maps,
config endpoints and error pages. Two layers, following the approach common
to tools like gitleaks/trufflehog and the academic literature on secret
leakage (Meli, McNiece & Reaves, "How Bad Can It Git? Characterizing Secret
Leakage in Public GitHub Repositories", NDSS 2019):

1. **Provider-specific patterns** with a distinctive prefix/shape → high precision.
2. **Generic high-entropy assignments** (``api_key = "…"``) gated by Shannon
   entropy → catches the long tail, reported at lower confidence.

Every match is redacted before it leaves this module: we keep a short prefix so
a human can recognise the credential type, and a SHA-256 fingerprint so the
same secret de-duplicates across files — never the secret itself.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass

__all__ = ["SecretMatch", "scan_text", "redact", "shannon_entropy", "PATTERNS"]


@dataclass(frozen=True)
class SecretPattern:
    id: str
    name: str
    regex: re.Pattern[str]
    severity: str
    group: int = 0
    min_entropy: float = 0.0


def _p(id_, name, rx, sev, group=0, ent=0.0):
    return SecretPattern(id_, name, re.compile(rx), sev, group, ent)


PATTERNS: list[SecretPattern] = [
    _p("aws-access-key", "AWS access key ID", r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b", "high", 1),
    _p("aws-secret-key", "AWS secret access key",
       r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"]([0-9a-zA-Z/+]{40})['\"]", "critical", 1, 4.0),
    _p("gcp-api-key", "Google API key", r"\b(AIza[0-9A-Za-z\-_]{35})\b", "medium", 1),
    _p("gcp-service-account", "Google service-account private key",
       r"\"type\":\s*\"service_account\"", "critical"),
    _p("github-token", "GitHub token", r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b", "critical", 1),
    _p("github-fine-grained", "GitHub fine-grained token", r"\b(github_pat_[A-Za-z0-9_]{82})\b", "critical", 1),
    _p("gitlab-token", "GitLab personal access token", r"\b(glpat-[A-Za-z0-9\-_]{20})\b", "critical", 1),
    _p("slack-token", "Slack token", r"\b(xox[abposr]-[A-Za-z0-9-]{10,72})\b", "high", 1),
    _p("slack-webhook", "Slack incoming webhook",
       r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})", "medium", 1),
    _p("stripe-secret", "Stripe secret key", r"\b((?:sk|rk)_live_[0-9a-zA-Z]{20,99})\b", "critical", 1),
    _p("stripe-publishable", "Stripe publishable key (usually public by design)",
       r"\b(pk_live_[0-9a-zA-Z]{20,99})\b", "info", 1),
    _p("twilio-key", "Twilio API key", r"\b(SK[0-9a-fA-F]{32})\b", "high", 1),
    _p("sendgrid-key", "SendGrid API key", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b", "high", 1),
    _p("mailgun-key", "Mailgun API key", r"\b(key-[0-9a-zA-Z]{32})\b", "high", 1),
    _p("openai-key", "OpenAI API key", r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})\b", "critical", 1),
    _p("anthropic-key", "Anthropic API key", r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,})\b", "critical", 1),
    _p("huggingface-token", "Hugging Face token", r"\b(hf_[A-Za-z0-9]{34,})\b", "high", 1),
    _p("npm-token", "npm access token", r"\b(npm_[A-Za-z0-9]{36})\b", "high", 1),
    _p("pypi-token", "PyPI upload token", r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,})\b", "critical", 1),
    _p("shopify-token", "Shopify access token", r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b", "high", 1),
    _p("square-token", "Square access token", r"\b(EAAA[A-Za-z0-9\-_]{60})\b", "high", 1),
    _p("azure-storage", "Azure storage connection string",
       r"(DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,})", "critical", 1),
    _p("firebase-url", "Firebase Realtime Database URL (check rules)",
       r"(https://[a-z0-9\-]+\.firebaseio\.com)", "info", 1),
    _p("private-key", "Private key block",
       r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----", "critical"),
    _p("jwt", "JSON Web Token", r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b", "medium", 1),
    _p("basic-auth-url", "Credentials embedded in URL",
       r"\b([a-z][a-z0-9+.\-]*://[^\s:/@\"']{1,64}:[^\s:/@\"']{3,64}@[^\s/\"']+)", "high", 1),
    _p("generic-secret", "Generic secret assignment",
       r"(?i)\b(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd)\b"
       r"\s*[:=]\s*['\"]([A-Za-z0-9_\-+/=.]{16,128})['\"]", "medium", 1, 3.5),
]

# obvious placeholders that are not real secrets
_PLACEHOLDER = re.compile(r"(?i)(x{6,}|\*{4,}|example|sample|dummy|placeholder|changeme|your[_-]?|<[^>]+>|\$\{|test(?:ing)?key|0{8,}|1234567)")


@dataclass(frozen=True)
class SecretMatch:
    pattern_id: str
    name: str
    severity: str
    redacted: str
    fingerprint: str
    line: int
    entropy: float

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def redact(secret: str, keep: int = 6) -> str:
    """Keep a recognisable prefix only: 'AKIAIO…[20 chars]'."""
    if len(secret) <= keep + 2:
        return secret[:2] + "…" + f"[{len(secret)} chars]"
    return secret[:keep] + "…" + f"[{len(secret)} chars]"


def scan_text(text: str, *, max_matches: int = 200) -> list[SecretMatch]:
    """Scan text for secrets. Returns redacted, de-duplicated matches."""
    out: list[SecretMatch] = []
    seen: set[tuple[str, str]] = set()
    # pre-compute line offsets for line numbers
    line_starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            line_starts.append(i + 1)

    def line_of(pos: int) -> int:
        lo, hi = 0, len(line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if line_starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    for pat in PATTERNS:
        for m in pat.regex.finditer(text):
            secret = m.group(pat.group) if pat.group else m.group(0)
            if _PLACEHOLDER.search(secret):
                continue
            ent = shannon_entropy(secret)
            if pat.min_entropy and ent < pat.min_entropy:
                continue
            fp = hashlib.sha256(secret.encode()).hexdigest()[:16]
            key = (pat.id, fp)
            if key in seen:
                continue
            # a provider-specific hit supersedes a generic hit on the same value
            if pat.id == "generic-secret" and any(s.fingerprint == fp for s in out):
                continue
            seen.add(key)
            out.append(SecretMatch(pat.id, pat.name, pat.severity, redact(secret), fp, line_of(m.start()), round(ent, 2)))
            if len(out) >= max_matches:
                return out
    return out
