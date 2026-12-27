"""Remove credentials and email addresses before text leaves the server.

Pattern matching is best effort: it catches common shapes, not every secret.
Keep repetitions bounded, so that a huge log line cannot stall the agent.
"""

import re
from collections.abc import Callable

MASK = "[REDACTED]"

# A quoted value, also inside JSON that was itself written as a JSON string.
_QUOTED = r"\\\"(?:[^\"\\\n]|\\[^\"\n])*+\\\"|\"(?:[^\"\\\n]|\\.)*+\"|'(?:[^'\\\n]|\\.)*+'"
_IS = r"(?:\\?[\"'])?\s{0,5}[:=]\s{0,5}"

# "session", "csrf" and "webhook" are also everyday words and variable names, so what follows has
# to look like a value: not a call, an attribute or the same name again.
_WORD = r"(?:session|[cx]srf|webhook)"
_VALUE = rf"(?!(?:{_WORD}|none|null|true|false)\b)[^\s,;&()'\"\\\[\]{{}}=]++={{0,2}}(?![(\[=])"


def _card(match: re.Match[str]) -> str:
    """Mask a card number, but not other long numbers. The last group may be a security code."""
    text, separator = match[0], match[1] or match[2]
    for number in (text, text.rsplit(separator, 1)[0]) if separator else (text,):
        digits = [int(c) for c in number if c.isdigit()]
        doubled = [sum(divmod(2 * digit, 10)) for digit in digits[-2::-2]]
        if len(digits) >= 13 and (sum(digits[-1::-2]) + sum(doubled)) % 10 == 0:
            return MASK + text[len(number) :]
    return text


_PATTERNS: list[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]] = [
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*KEY-----|\Z)", re.S),
        MASK,
    ),
    (re.compile(r"(://[^\s:/@]{0,200}):[^\s/@]{1,500}@"), rf"\1:{MASK}@"),
    # The whole header, whatever the scheme: text, JSON, a list of values or a (name, value) pair.
    (
        re.compile(
            r"(?i)(authorization[\w-]{0,40}(?:\\?[\"']\s{0,5}[:=,]|\s{0,5}[:=])\s{0,5}"
            rf"(?:\[(?!REDACTED)\s{{0,5}})?(?:b(?=[\"']))?)(?:{_QUOTED}|"
            r"(?:(?:basic|bearer|token|digest|negotiate|api-?key|aws4-hmac-sha256)\s{1,5})?"
            r"[^\s,;&\"'\\]+(?:,\s{0,3}\w{1,30}=[^\s,]{1,2000}){0,10})"
        ),
        rf"\1{MASK}",
    ),
    (re.compile(r"(?i)\b(bearer|basic)\s+[\w.~+/=-]{8,}"), rf"\1 {MASK}"),
    (re.compile(r"\beyJ[\w-]{5,}\.[\w-]+\.[\w-]*"), MASK),
    (re.compile(r"\b(?:sk|pk|rk)[-_][\w-]{16,}"), MASK),
    (re.compile(r"\b(?:gh[pousr]_|github_pat_|xox[abprs]-|AIza|AKIA|ASIA)[\w-]{12,}"), MASK),
    (re.compile(r"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\S+"), MASK),
    (re.compile(r"https://hooks\.slack\.com/\S+"), MASK),
    # A connection string has parts of its own: Server=db;User Id=sa;Password=x
    (
        re.compile(
            r"(?i)((?<![a-z])(?:dsn|connection[_-]?(?:string|ur[il])|conn[_-]?str(?:ing)?)"
            rf"[\w-]{{0,40}}{_IS})(?:{_QUOTED}|[^\s,]+(?:\s\w{{1,20}}=[^\s,]{{1,500}}){{0,20}})"
        ),
        rf"\1{MASK}",
    ),
    (
        re.compile(
            r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|cookie|private[_-]?key"
            r"|sess(?:ion)?[_-]?(?:id|key)|[cx]srf[_-]?(?:key|value)|webhook[_-]?(?:ur[il]|id|key))"
            rf"[\w-]{{0,40}}{_IS})(?:{_QUOTED}|[^\s,;&]+)"
        ),
        rf"\1{MASK}",
    ),
    (
        re.compile(
            rf"(?i)({_WORD}(?:\\?[\"']\s{{0,5}}[:=]\s{{0,5}}|=))(?:{_QUOTED}|{_VALUE})"
            rf"|({_WORD}\s{{0,5}}[:=]\s{{1,5}})"
            rf"(?:{_QUOTED}|https?://\S+|(?=[a-z_-]{{0,64}}\d)[\w-]{{12,}}+(?![.(\[]))"
        ),
        lambda match: f"{match[1] or match[2]}{MASK}",
    ),
    # Every card network starts with 2 to 6. Times in milliseconds start with 1.
    (
        re.compile(
            r"(?<![\d.])(?:[2-6]\d{12,18}|[2-6]\d{3}([ -])\d{4}\1\d{4}\1\d{1,4}(?:\1\d{1,3})?"
            r"|3[47]\d{2}([ -])\d{6}\2\d{5})(?!\d|\.\d)"
        ),
        _card,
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
