"""PagerDuty, through the Events API v2. It hears about incidents only, because it wakes people."""

import httpx2

from ..config import Settings
from ..store import Incident
from .base import alert_of, clip, iso, one_line, request

URL = "https://events.pagerduty.com/v2/enqueue"


def dedup_key(incident: Incident) -> str:
    """The same for every incident with this error, so PagerDuty adds it to an open alert."""
    return f"inci:{incident.fingerprint}"


def pagerduty_payload(incident: Incident, key: str, hint: str = "") -> dict:
    alert = alert_of(incident)
    details = {item.name: clip(item.text, item.limit) for item in alert.items}
    details = {"Root cause": clip(alert.description, 1500), **details}
    if hint:
        details["Next"] = hint
    return {
        "routing_key": key,
        "event_action": "trigger",
        "dedup_key": dedup_key(incident),
        "client": "Inci",
        "payload": {
            "summary": clip(one_line(alert.title), 1024),
            "source": clip(alert.source, 200),
            "severity": "error",
            "timestamp": iso(incident.last_seen),
            "custom_details": details,
        },
    }


class PagerDuty:
    name = "PagerDuty"
    reactions = False
    alerts_only = True

    def __init__(self, settings: Settings, client: httpx2.Client):
        self._key = settings.pagerduty_routing_key.get_secret_value()
        self._client = client

    def send(self, incident: Incident, hint: str) -> None:
        self._post(pagerduty_payload(incident, self._key, hint))

    def send_pull(self, incident: Incident | None, text: str, url: str) -> None:
        """Nothing to wake anyone for."""

    def send_digest(self, title: str, lines: list[str]) -> None:
        """Nothing to wake anyone for."""

    def send_test(self) -> None:
        """Resolve an alert that does not exist. This tests the key without paging anyone."""
        self._post({"routing_key": self._key, "event_action": "resolve", "dedup_key": "inci:test"})

    def _post(self, payload: dict) -> None:
        request(self._client, self.name, "POST", URL, json=payload)
