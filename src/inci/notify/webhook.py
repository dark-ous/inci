"""Any other program: a JSON document, signed if there is a secret."""

import hashlib
import hmac
import json
import time

import httpx2

from ..config import Settings
from ..store import Incident
from .base import iso, request

SIGNATURE = "X-Inci-Signature-256"


def sign(body: bytes, secret: str) -> str:
    """Written the way GitHub does it, so that existing code can check it."""
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def incident_document(incident: Incident) -> dict:
    result = incident.result or {}
    return {
        "id": incident.id,
        "fingerprint": incident.fingerprint,
        "source": incident.source,
        "signature": incident.signature,
        "text": incident.text,
        "count": incident.count,
        "first_seen": iso(incident.first_seen),
        "last_seen": iso(incident.last_seen),
        "regression": incident.is_regression,
        "report": result.get("report"),
        "not_diagnosed": None if result.get("report") else result.get("reason"),
        "grouped": list(incident.grouped),
        "pull_request": incident.pull,
    }


class Webhook:
    name = "webhook"
    reactions = False
    alerts_only = False

    def __init__(self, settings: Settings, client: httpx2.Client):
        self._url = settings.webhook_url.get_secret_value()
        self._secret = settings.webhook_secret.get_secret_value()
        self._client = client

    def send(self, incident: Incident, hint: str) -> None:
        self._post("incident", {"incident": incident_document(incident)})

    def send_pull(self, incident: Incident | None, text: str, url: str) -> None:
        number = incident.id if incident else None
        self._post("pull_request", {"incident_id": number, "url": url})

    def send_digest(self, title: str, lines: list[str]) -> None:
        self._post("digest", {"title": title, "lines": lines})

    def send_test(self) -> None:
        self._post("test", {})

    def _post(self, event: str, content: dict) -> None:
        # The time is signed too, so that a receiver can refuse a message that is played again.
        body = json.dumps({"event": event, "sent_at": iso(time.time()), **content}).encode()
        headers = {"Content-Type": "application/json", "User-Agent": "Inci"}
        if self._secret:
            headers[SIGNATURE] = sign(body, self._secret)
        request(self._client, self.name, "POST", self._url, content=body, headers=headers)
