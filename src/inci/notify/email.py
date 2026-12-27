"""Email over SMTP. What belongs to one error is kept in one thread."""

import logging
import smtplib
import ssl
from collections.abc import Callable
from contextlib import suppress
from email.message import EmailMessage
from email.utils import formatdate, parseaddr

from ..config import Settings
from ..store import Incident
from .base import TIMEOUT, NotifyError, clip, one_line, render_text

log = logging.getLogger(__name__)


def _subject(incident: Incident) -> str:
    report = (incident.result or {}).get("report") or {}
    return clip(f"[Inci] #{incident.id} {one_line(report.get('title') or incident.signature)}", 200)


class Email:
    name = "email"
    reactions = False
    alerts_only = False

    def __init__(self, settings: Settings, connect: Callable[[], smtplib.SMTP] | None = None):
        self._settings = settings
        self._connect = connect or self._open
        self._domain = parseaddr(settings.smtp_from)[1].rpartition("@")[2] or "localhost"

    def send(self, incident: Incident, hint: str) -> None:
        self._send(
            _subject(incident),
            render_text(incident, hint),
            identity=self._id(incident),
            parents=[self._thread(incident)],
        )

    def send_pull(self, incident: Incident | None, text: str, url: str) -> None:
        if incident is None:
            self._send("[Inci] Draft pull request", text)
            return
        parents = [self._thread(incident), self._id(incident)]
        self._send(f"Re: {_subject(incident)}", text, parents=parents)

    def send_digest(self, title: str, lines: list[str]) -> None:
        self._send(f"[Inci] {one_line(title)}", "\n".join(lines))

    def send_test(self) -> None:
        self._send("[Inci] Test", "Inci is connected.")

    def _id(self, incident: Incident) -> str:
        """The same when an alert is sent again, but not the same on two servers."""
        when = int(incident.first_seen * 1000)
        return f"<inci-{incident.fingerprint}-{when}-{incident.id}@{self._domain}>"

    def _thread(self, incident: Incident) -> str:
        """No message has this id. Naming it as their parent is what joins all of them."""
        return f"<inci-{incident.fingerprint}@{self._domain}>"

    def _send(
        self, subject: str, text: str, identity: str = "", parents: list[str] | None = None
    ) -> None:
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = self._settings.smtp_from
        message["To"] = ", ".join(self._settings.smtp_recipients)
        message["Date"] = formatdate()
        message["Auto-Submitted"] = "auto-generated"  # no out-of-office replies
        if identity:
            message["Message-ID"] = identity
        if parents:
            message["In-Reply-To"] = parents[-1]
            message["References"] = " ".join(parents)
        message.set_content(text)
        # An error can repeat an address or what the server said, so only its kind is kept.
        try:
            server = self._connect()
            try:
                refused = server.send_message(message)
            finally:  # it is sent or not by now, so a failed goodbye must not change that
                with suppress(OSError, smtplib.SMTPException):
                    server.quit()
        except smtplib.SMTPRecipientsRefused as error:
            codes = [code for code, _ in error.recipients.values()]
            permanent = all(code >= 500 for code in codes)
            raise NotifyError("the mail server refused every recipient", permanent) from None
        except smtplib.SMTPResponseException as error:
            raise NotifyError(
                f"the mail server answered {error.smtp_code} ({type(error).__name__})",
                error.smtp_code >= 500,
            ) from None
        except smtplib.SMTPNotSupportedError:
            raise NotifyError(
                "the mail server lacks encryption, login or another needed feature", True
            ) from None
        except (OSError, smtplib.SMTPException) as error:
            raise NotifyError(f"mail server unreachable: {type(error).__name__}") from None
        if refused:  # sending again would repeat it for the others
            log.warning("the mail server refused %d of the recipients", len(refused))

    def _open(self) -> smtplib.SMTP:
        settings = self._settings
        address = (settings.smtp_host, settings.smtp_port)
        if settings.smtp_tls == "ssl":
            context = ssl.create_default_context()
            server = smtplib.SMTP_SSL(*address, timeout=TIMEOUT, context=context)
        else:
            server = smtplib.SMTP(*address, timeout=TIMEOUT)
        try:
            if settings.smtp_tls == "starttls":
                server.starttls(context=ssl.create_default_context())
            if settings.smtp_user:
                server.login(settings.smtp_user, settings.smtp_password.get_secret_value())
        except BaseException:
            server.close()
            raise
        return server
