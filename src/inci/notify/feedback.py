"""Was the diagnosis right? People answer with a reaction in Discord or `inci feedback`."""

import logging
import time
from collections import Counter

import httpx2

from ..config import Settings
from ..store import Store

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


def stats(store: Store) -> str:
    rows = store.diagnoses()
    if not rows:
        return "No diagnoses yet."
    reviewed = [row for row in rows if row.verdict]
    lines = [f"Diagnoses: {len(rows)}, reviewed by a person: {len(reviewed)}"]
    if not reviewed:
        return "\n".join([*lines, "Review one with: inci feedback <id> right|wrong"])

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
    return "\n".join(lines)
