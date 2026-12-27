"""Was the diagnosis right? People answer with a reaction in Discord or `inci feedback`.

`inci stats` sums that up, together with what the work cost.
"""

import logging
import time
from collections import Counter

import httpx2

from ..config import Settings
from ..redact import Redactor
from ..store import Incident, Store

log = logging.getLogger(__name__)

API = "https://discord.com/api/v10"
POLL_SECONDS = 300
MAX_AGE = 7 * 86400
MAX_ALERTS = 20
_VOTES = {"✅": 1, "👍": 1, "❌": -1, "👎": -1}


class FeedbackError(Exception):
    pass


def verdict_of(message: dict) -> str | None:
    """More people for than against, or the other way round. None if nobody, or a tie."""
    score = 0
    for reaction in message.get("reactions", []):
        count = reaction.get("count", 0) - bool(reaction.get("me"))
        score += _VOTES.get(reaction.get("emoji", {}).get("name"), 0) * count
    return None if score == 0 else "right" if score > 0 else "wrong"


class Reactions:
    """Reads reactions to recent alerts. The bot only needs to see the channel's history."""

    def __init__(self, settings: Settings, store: Store, client: httpx2.Client | None = None):
        token = settings.discord_bot_token.get_secret_value()
        self.enabled = bool(token)
        self._store = store
        self._client = client or httpx2.Client(timeout=10)
        self._headers = {"Authorization": f"Bot {token}"}
        self._next_poll = float("-inf")

    def read(self, channel: str, message: str) -> dict | None:
        """The message, or None if it was deleted."""
        url = f"{API}/channels/{channel}/messages/{message}"
        try:
            response = self._client.get(url, headers=self._headers)
            if response.status_code == 404:
                return None
            if response.status_code != 200:
                raise FeedbackError(f"Discord returned HTTP {response.status_code}")
            return response.json()
        except (httpx2.HTTPError, ValueError) as error:
            raise FeedbackError(f"Discord unreachable: {type(error).__name__}") from None

    def poll(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        if not self.enabled or now < self._next_poll:
            return
        self._next_poll = now + POLL_SECONDS
        for incident_id, channel, message in self._store.recent_alerts(MAX_AGE, MAX_ALERTS):
            try:
                found = self.read(channel, message)
            except FeedbackError as error:
                log.warning("cannot read reactions: %s", error)
                return
            if found is not None:
                self._store.set_reaction(incident_id, verdict_of(found))


def _count(number: int, one: str, many: str) -> str:
    return f"{number:,} {one if number == 1 else many}"


def dollars(cost: float) -> str:
    return f"${cost:,.2f}" if cost >= 1 else f"${cost:.4f}"


def spend_today(store: Store, limit: float = 0) -> str:
    """What the models cost since midnight UTC, and the daily limit if there is one."""
    usage = store.usage_today()
    if not limit and usage.requests and usage.unpriced == usage.requests:
        return "Today (UTC): unpriced"
    text = f"Today (UTC): {dollars(usage.cost)}"
    if limit:
        text += f" of the {dollars(limit)} daily limit"
    if usage.unpriced:
        text += f" + {_count(usage.unpriced, 'request', 'requests')} without a known price"
    return f"{text}, limit reached" if limit and usage.cost >= limit else text


def usage_lines(store: Store) -> list[str]:
    """Tokens and estimated cost of every request to a model, whatever came of it."""
    rows = store.model_usage()
    if not rows:
        return []

    def total(name: str) -> int:
        return sum(getattr(row, name) for row in rows)

    def price(cost: float, unpriced: int, requests: int) -> str:
        if unpriced == requests:
            return "unpriced"
        return f"{dollars(cost)} + {unpriced} unpriced" if unpriced else dollars(cost)

    lines = [
        f"Tokens: {total('input_tokens'):,} in, {total('cache_creation_tokens'):,} written to "
        f"cache, {total('cache_read_tokens'):,} read from cache, {total('output_tokens'):,} out"
    ]
    requests, unpriced = total("requests"), total("unpriced")
    lines.append(f"Estimated cost: {price(total('cost'), unpriced, requests)}")
    if unpriced:
        names = ", ".join(sorted({row.model for row in rows if row.unpriced}))
        share = f"{unpriced} of {_count(requests, 'request', 'requests')}"
        lines.append(f"Unpriced: {share}, no known price for {names}")
    for row in rows:
        cost = price(row.cost, row.unpriced, row.requests)
        asked = _count(row.requests, "request", "requests")
        lines.append(f"  {row.kind:13} {row.model:28} {asked}, {cost}")
    return lines


def _review(rows: list[Incident]) -> list[str]:
    reviewed = [row for row in rows if row.verdict]
    lines = [f"Diagnoses: {len(rows)}, reviewed by a person: {len(reviewed)}"]
    if steps := [row.result["steps"] for row in rows if row.result.get("steps")]:
        lines.append(f"Average steps per diagnosis: {sum(steps) / len(steps):.1f}")
    if not reviewed:
        return [*lines, "Review one with: inci feedback <id> right|wrong"]

    def score(label: str, group: list) -> str:
        right = sum(row.verdict == "right" for row in group)
        return f"{label:28} {right} of {len(group)} right ({right / len(group):.0%})"

    lines += ["", score("All", reviewed)]
    for title, key in (
        ("confidence", lambda row: row.result["report"]["confidence"]),
        ("model", lambda row: row.result.get("model", "unknown")),
    ):
        for value, _ in Counter(map(key, reviewed)).most_common():
            lines.append(score(f"{title} {value}", [r for r in reviewed if key(r) == value]))
    if len(reviewed) < 20:
        lines += ["", "Fewer than 20 reviews, so treat these numbers as a hint."]
    return lines


def _untracked(rows: list[Incident]) -> list[str]:
    """Older versions counted cached tokens as ordinary ones, so their cost is not known."""
    old = [row.result for row in rows if "input_tokens" in row.result]
    old = [result for result in old if "cache_read_tokens" not in result]
    if not old:
        return []
    spent, written = (sum(r.get(key, 0) for r in old) for key in ("input_tokens", "output_tokens"))
    return [
        f"Not included: {_count(len(old), 'diagnosis', 'diagnoses')} from before costs were "
        f"tracked, with {spent:,} tokens in and {written:,} out"
    ]


def stats(store: Store, redact: Redactor | None = None, daily_limit: float = 0) -> str:
    """How good the diagnoses were, what they cost, and what causes most of the noise."""
    redact = redact or Redactor()
    rows = store.diagnoses()

    def noise(title: str, found: list[tuple[str, int, int]]) -> list[str]:
        listed = [
            f"{seen:>7}x in {_count(incidents, 'incident', 'incidents')}  "
            f"{' '.join(redact(name).split())[:100]}"
            for name, seen, incidents in found
        ]
        return [title, *listed] if listed else []

    ignored = [
        f"{count:>7}x {' '.join(redact(rule).split())[:100]}"
        for rule, count in store.ignored_rules()
    ]
    usage = usage_lines(store)
    if usage or daily_limit:
        usage.append(spend_today(store, daily_limit))
    sections = [
        _review(rows) if rows else ["No diagnoses yet."],
        [*usage, *_untracked(rows)],
        ["Ignored because of your rules:", *ignored] if ignored else [],
        noise("Noisiest errors:", store.noisiest_errors()),
        noise("Noisiest logs:", store.noisiest_sources()),
    ]
    return "\n\n".join("\n".join(lines) for lines in sections if lines)
