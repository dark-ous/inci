"""What a request to a model costs, estimated from public list prices.

Prices are in US dollars per million tokens, for standard requests with text. A model that is not
listed has no price: None means unknown, never free. Discounts, taxes and free quotas are ignored.

Claude: https://platform.claude.com/docs/en/about-claude/pricing, checked 2026-12-27.
Gemini: https://ai.google.dev/gemini-api/docs/pricing, Flash 3 and newer as of 2026-12-06 and
3.5 Flash-Lite as of 2026-12-27. The prices of the older 2.5 models and 3.1 Pro come from memory, so
check them before relying on them.
"""

import re
from datetime import UTC, date, datetime
from typing import NamedTuple


class Price(NamedTuple):
    input: float
    output: float  # includes thinking
    cache_read: float
    cache_write: float


def _claude(input: float, output: float, cache_read: float) -> Price:
    return Price(input, output, cache_read, input * 1.25)  # caches that live for 5 minutes


def _gemini(input: float, output: float, cache_read: float) -> Price:
    return Price(input, output, cache_read, input)  # writing to the automatic cache is free


_OPUS_4 = _claude(15, 75, 1.5)
_OPUS_4_5 = _claude(5, 25, 0.5)
_SONNET_4 = _claude(3, 15, 0.3)
_GEMINI_FLASH = _gemini(1.5, 7.5, 0.15)

PRICES = {
    "claude-fable-5-2": _claude(8, 40, 0.2),
    "claude-fable-5-1": _claude(10, 50, 0.25),
    "claude-fable-5": _claude(10, 50, 1),
    "claude-mythos-5-2": _claude(8, 40, 0.2),
    "claude-mythos-5-1": _claude(10, 50, 0.25),
    "claude-mythos-5": _claude(10, 50, 1),
    "claude-opus-5-6": _claude(4, 20, 0.2),
    "claude-opus-5-5": _claude(4, 20, 0.2),
    "claude-opus-5": _OPUS_4_5,
    "claude-opus-4-8": _OPUS_4_5,
    "claude-opus-4-7": _OPUS_4_5,
    "claude-opus-4-6": _OPUS_4_5,
    "claude-opus-4-5": _OPUS_4_5,
    "claude-opus-4-1": _OPUS_4,
    "claude-opus-4": _OPUS_4,
    "claude-sonnet-5-6": _claude(2, 10, 0.1),
    "claude-sonnet-5-5": _claude(2, 10, 0.1),
    "claude-sonnet-5": _claude(2, 10, 0.2),
    "claude-sonnet-4-6": _SONNET_4,
    "claude-sonnet-4-5": _SONNET_4,
    "claude-sonnet-4": _SONNET_4,
    "claude-haiku-5-5": _claude(0.1, 0.5, 0.01),
    "claude-haiku-4-5": _claude(1, 5, 0.1),
    "gemini-3.8-flash": _GEMINI_FLASH,
    "gemini-3.6-flash": _GEMINI_FLASH,
    "gemini-3.5-flash-lite": _gemini(0.3, 2.5, 0.03),
    "gemini-3.1-flash-lite": _gemini(0.25, 1.5, 0.025),
    "gemini-3.1-pro": _gemini(2, 12, 0.2),
    "gemini-3-flash": _gemini(0.5, 3, 0.05),
    "gemini-2.5-pro": _gemini(1.25, 10, 0.125),
    "gemini-2.5-flash": _gemini(0.3, 2.5, 0.03),
    "gemini-2.5-flash-lite": _gemini(0.1, 0.4, 0.01),
}

# Requests with a prompt over this many tokens, cached ones included, have another price.
_LONG_PROMPT = {
    "claude-haiku-5-5": (100_000, _claude(0.5, 2.5, 0.05)),
    "gemini-3.1-pro": (200_000, _gemini(4, 18, 0.4)),
    "gemini-2.5-pro": (200_000, _gemini(2.5, 15, 0.25)),
}

# Launch prices, which end on this day.
_LAUNCH = {
    "gemini-3.8-flash": (date(2027, 1, 1), _gemini(0.75, 3.75, 0.075)),
    "gemini-3.6-flash": (date(2027, 1, 1), _gemini(0.75, 3.75, 0.075)),
}

_ALIASES = {
    "claude-opus-4-0": "claude-opus-4",
    "claude-sonnet-4-0": "claude-sonnet-4",
    "gemini-3.5-flash": "gemini-3.6-flash",  # Google answers with the newer model
}

# -20260901, @20260901, -2026-09-01, -v1:0, -latest, -001, -preview, -preview-09-2026
_VERSION = re.compile(
    r"(?:[-@]\d{8}|-\d{4}-\d\d-\d\d|-v\d(?::\d)?|@?-?latest|-\d{3}|-preview(?:-\d\d-\d{2,4})?)$"
)


def normalize(model: str) -> str:
    """The name in the price list: without a cloud's prefix, a date or a version."""
    name = model.strip().lower().rsplit("/", 1)[-1]
    name = re.sub(r"^(?:[a-z-]+\.)?anthropic\.", "", name)
    if name.startswith("claude"):
        name = name.replace(".", "-")
    while (shorter := _VERSION.sub("", name)) != name:
        name = shorter
    return _ALIASES.get(name, name)


def estimate_cost(
    model: str,
    input_tokens: int = 0,
    output_tokens: int = 0,
    cache_creation_tokens: int = 0,
    cache_read_tokens: int = 0,
    day: date | None = None,
) -> float | None:
    """US dollars for one request, or None if the model has no known price.

    `input_tokens` are those that did not touch the cache.
    """
    name = normalize(model)
    price = PRICES.get(name)
    if price is None:
        return None
    if name in _LAUNCH and (day or datetime.now(UTC).date()) < _LAUNCH[name][0]:
        price = _LAUNCH[name][1]
    if name in _LONG_PROMPT:
        limit, long_price = _LONG_PROMPT[name]
        if input_tokens + cache_creation_tokens + cache_read_tokens > limit:
            price = long_price
    return (
        input_tokens * price.input
        + output_tokens * price.output
        + cache_creation_tokens * price.cache_write
        + cache_read_tokens * price.cache_read
    ) / 1_000_000
