"""Command line entry point."""

import argparse
import grp
import logging
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from pydantic import ValidationError

from .agent import Ignored
from .config import Settings
from .containers import ContainerError
from .detector import Detector
from .feedback import FeedbackError, Reactions, stats
from .llm import LLMError, start_session
from .notify import Notifier, NotifyError, render_text
from .redact import Redactor
from .rules import RulesError, read_rules
from .service import Service, result_of
from .store import Store


def load_settings() -> Settings:
    try:
        return Settings()
    except ValidationError as error:
        # Never print the values: they may be tokens.
        for item in error.errors():
            name = item["loc"][0] if item["loc"] else "settings"
            print(f"{name}: {item['msg']}", file=sys.stderr)
        raise SystemExit(2) from None


def check(settings: Settings, live: bool) -> int:
    failed = False

    def show(state: str, message: str) -> None:
        nonlocal failed
        failed |= state == "FAIL"
        print(f"[{state:4}] {message}")

    show("ok", f"provider {settings.provider}, model {settings.model}")
    if not settings.api_key:
        name = "ANTHROPIC_API_KEY" if settings.provider == "claude" else "GEMINI_API_KEY"
        show("FAIL", f"{name} is not set")

    if os.geteuid() == 0:
        show("warn", "running as root; use a dedicated read-only user")
    groups = set()
    for gid in os.getgroups():
        try:
            groups.add(grp.getgrgid(gid).gr_name)
        except KeyError:
            continue
    for name in sorted(groups & {"docker", "sudo", "wheel", "lxd"}):
        show("warn", f"this user is in the {name} group, which can lead to root access")

    store = Store(":memory:")
    service = Service(settings, store)
    paths = service.watcher.paths()
    if not paths and (settings.log_patterns or not service.containers):
        show("FAIL", "INCI_LOG_FILES matches no files this user can see")
    for watcher in service.containers:
        try:
            containers = watcher.containers()
        except ContainerError as error:
            show("FAIL", str(error))
            continue
        for container in containers:
            show("ok", f"can see {container.name}")
        if not containers:
            show("warn", f"no matching {watcher.api.label} containers are running")
        for problem in watcher.api.excess_access():
            show("warn", problem)
    if settings.reading == "agent":
        show(
            "warn",
            "INCI_READING=agent skips the built-in detector, so errors wait for the next scan",
        )
    for path in paths:
        if not os.access(path, os.R_OK):
            show("FAIL", f"cannot read {path}")
        elif os.access(path, os.W_OK):
            show("warn", f"can also write to {path}; it should be read-only")
        else:
            show("ok", f"can read {path}")
    if settings.source_dir:
        if not os.access(settings.source_dir, os.R_OK | os.X_OK):
            show("FAIL", f"cannot read {settings.source_dir}")
        elif os.access(settings.source_dir, os.W_OK):
            show("warn", f"can also write to {settings.source_dir}; it should be read-only")
        else:
            show("ok", f"can read {settings.source_dir}")
    if settings.rules_dir:
        try:
            rules = read_rules(settings.rules_dir)
        except RulesError as error:
            show("FAIL", str(error))
        else:
            for name in rules:
                show("ok", f"using your rules in {name}")
            if not rules:
                show("warn", f"no .md files with rules in {settings.rules_dir}")
            if settings.reading == "rules":
                show("warn", "your rules can only add new alerts with INCI_READING=both or agent")
    folder = settings.db_path.resolve().parent
    writable = os.access(folder, os.W_OK)
    show("ok" if writable else "FAIL", f"state folder {folder}")

    webhook = bool(settings.discord_webhook_url.get_secret_value())
    if not webhook:
        show("warn", "DISCORD_WEBHOOK_URL is not set; alerts go to the terminal")
    if live and not failed:
        try:
            start_session(settings, "Reply with OK.", []).send("Reply with OK.")
            show("ok", "the model answered")
        except LLMError as error:
            show("FAIL", str(error))
        if webhook:
            try:
                sent = Notifier(settings, Redactor(settings.secrets)).send_test()
                show("ok", "test message sent to Discord")
                reactions = Reactions(settings, store)
                if reactions.enabled and sent:
                    if reactions.read(*sent) is None:
                        raise FeedbackError("the bot cannot see the alert channel")
                    show("ok", "the bot can read reactions")
            except (NotifyError, FeedbackError) as error:
                show("FAIL", str(error))
    return int(failed)


def investigate_latest(settings: Settings, path: str) -> int:
    """Diagnose the newest error already in a log, and print the report."""
    store = Store(":memory:")
    service = Service(settings, store)
    path = str(Path(path).resolve())
    if path not in service.watcher.paths():
        print(f"{path} is not covered by INCI_LOG_FILES", file=sys.stderr)
        return 2
    detector, latest = Detector(path), None
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            latest = detector.feed(line.rstrip("\r\n")) or latest
    latest = detector.flush() or latest
    if latest is None:
        print("No errors found.")
        return 0
    incident_id, _ = store.record(latest, 1)
    try:
        diagnosis = service.diagnose(store.get(incident_id))
    except LLMError as error:
        print(error, file=sys.stderr)
        return 1
    if isinstance(diagnosis, Ignored):
        print(f"No alert, because of your rule: {diagnosis.rule}")
        return 0
    store.set_ready(incident_id, result_of(diagnosis, settings.model))
    print(service.redact(render_text(store.get(incident_id))))
    tokens = f"{diagnosis.input_tokens} in, {diagnosis.output_tokens} out"
    print(f"\n{diagnosis.steps} steps, tokens: {tokens}")
    return 0


def show_incidents(settings: Settings, incident_id: int | None) -> int:
    if not settings.db_path.exists():
        print("No incidents yet.")
        return 0
    store = Store(settings.db_path)
    redact = Redactor(settings.secrets)
    if incident_id is not None:
        incident = store.get(incident_id)
        print(redact(render_text(incident)) if incident else "No such incident.")
        return 0 if incident else 1
    for item in store.recent():
        seen = datetime.fromtimestamp(item.last_seen).strftime("%Y-%m-%d %H:%M")
        title = ((item.result or {}).get("report") or {}).get("title") or item.signature
        print(f"#{item.id:<4} {seen}  {item.state:7} {item.count:>5}x  {redact(title)[:100]}")
    return 0


def give_feedback(settings: Settings, incident_id: int, verdict: str, note: str) -> int:
    incident = Store(settings.db_path).get(incident_id) if settings.db_path.exists() else None
    if not incident or not (incident.result or {}).get("report"):
        print(f"Incident {incident_id} has no diagnosis to review.", file=sys.stderr)
        return 1
    Store(settings.db_path).set_feedback(incident_id, verdict, note[:1000])
    print(f"Marked incident {incident_id} as {verdict}. Inci will use this if it happens again.")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="inci", description="A read-only on-call agent.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("run", help="watch the logs and send alerts")
    check_parser = commands.add_parser("check", help="check settings and permissions")
    check_parser.add_argument(
        "--live", action="store_true", help="also call the model once and post a Discord test"
    )
    latest_parser = commands.add_parser("investigate", help="diagnose the newest error in a log")
    latest_parser.add_argument("log")
    incidents_parser = commands.add_parser("incidents", help="list incidents, or show one")
    incidents_parser.add_argument("id", type=int, nargs="?")
    feedback_parser = commands.add_parser("feedback", help="say if a diagnosis was right")
    feedback_parser.add_argument("id", type=int)
    feedback_parser.add_argument("verdict", choices=["right", "wrong"])
    feedback_parser.add_argument("note", nargs="?", default="", help="what the cause really was")
    commands.add_parser("stats", help="show how often diagnoses were right")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.Formatter.converter = time.gmtime
    # HTTP client logs include full URLs, and the webhook URL is a credential.
    for name in ("httpx", "httpx2", "httpcore", "httpcore2", "google_genai", "anthropic"):
        logging.getLogger(name).setLevel(logging.WARNING)

    settings = load_settings()
    if args.command == "check":
        raise SystemExit(check(settings, args.live))
    if args.command == "investigate":
        raise SystemExit(investigate_latest(settings, args.log))
    if args.command == "incidents":
        raise SystemExit(show_incidents(settings, args.id))
    if args.command == "feedback":
        raise SystemExit(give_feedback(settings, args.id, args.verdict, args.note))
    if args.command == "stats":
        exists = settings.db_path.exists()
        print(stats(Store(settings.db_path)) if exists else "No diagnoses yet.")
        return
    if not (settings.log_patterns or settings.docker_patterns or settings.k8s_patterns):
        print(
            "Set INCI_LOG_FILES or a container setting first, then run: inci check", file=sys.stderr
        )
        raise SystemExit(2)
    Service(settings, Store(settings.db_path)).run()
