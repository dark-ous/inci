"""Remove credentials and email addresses before text leaves the server.

Pattern matching is best effort: it catches common shapes, not every secret.
Keep repetitions bounded, so that a huge log line cannot stall the agent.
"""

import re

MASK = "[REDACTED]"

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*KEY-----|\Z)", re.S),
        MASK,
    ),
    (re.compile(r"(://[^\s:/@]{0,200}):[^\s/@]{1,500}@"), rf"\1:{MASK}@"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[\w.~+/=-]{8,}"), rf"\1 {MASK}"),
    (re.compile(r"\beyJ[\w-]{5,}\.[\w-]+\.[\w-]*"), MASK),
    (re.compile(r"\b(?:sk|pk|rk)[-_][\w-]{16,}"), MASK),
    (re.compile(r"\b(?:gh[pousr]_|github_pat_|xox[abprs]-|AIza|AKIA|ASIA)[\w-]{12,}"), MASK),
    (re.compile(r"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\S+"), MASK),
    (
        re.compile(
            r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie)"
            r"[\w-]{0,40}[\"']?\s{0,5}[:=]\s{0,5})(\"[^\"\n]*\"|'[^'\n]*'|[^\s,;&]+)"
        ),
        rf"\1{MASK}",
    ),
    (re.compile(r"\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}\b"), "[EMAIL]"),
]


class Redactor:
    def __init__(self, secrets: list[str] | None = None):
        self._secrets = sorted((s for s in secrets or [] if len(s) >= 6), key=len, reverse=True)

    def __call__(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, MASK)
        for pattern, replacement in _PATTERNS:
            text = pattern.sub(replacement, text)
        return text
