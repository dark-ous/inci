"""Command line entry point."""

import argparse
import grp
import logging
import os
import sqlite3
import sys
import time
from contextlib import closing
from datetime import datetime
from pathlib import Path

from pydantic import ValidationError

from .agent import Ignored, RulesError, read_rules
from .config import Settings
from .llm import LLMError, estimate_cost, start_session
from .notify import (
    FeedbackError,
    Notifier,
    NotifyError,
    Reactions,
    render_text,
    spend_today,
    stats,
    usage_lines,
)
from .pr import Declined, GitHub, GitHubError, printable, pull_text
from .redact import Redactor
from .service import Service, result_of
from .sources import ContainerError, Detector, JournalError, service_state
from .store import Store
from .web import UIServer, is_loopback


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
    others = service.containers or service.journal or service.services
    if not paths and (settings.log_patterns or not others):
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
    for name in service.journal.names() if service.journal else []:
        try:
            entry = service.journal.newest(name)
        except JournalError as error:
            advice = (
                "; see the journal part of docs/DEPLOY.md" if "permission" in str(error) else ""
            )
            show("FAIL", f"cannot read {name}: {error}{advice}")
            continue
        if entry:
            show("ok", f"can read {name}")
        else:
            show(
                "warn",
                f"{name} has no entries; check the unit's name, and that this user is in the "
                "systemd-journal group",
            )
    for name in service.services.names() if service.services else []:
        try:
            state = service_state(name)
        except JournalError as error:
            show("FAIL", f"cannot check service {name}: {error}")
            continue
        if state.load == "not-found":
            show("warn", f"there is no service {name}")
        elif state.problem:
            show("warn", state.problem.removeprefix("ERROR "))
        else:
            show("ok", f"can check service {name}: {state}")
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
    if settings.github_repo and settings.github_token.get_secret_value():
        try:
            github = GitHub(settings)
            show("ok", f"can read {github.repo} on GitHub")
            if not github.can_push:
                show("FAIL", "the GitHub token cannot write to this repository")
            if not settings.source_dir:
                show("warn", "pull requests also need INCI_SOURCE_DIR")
            elif settings.auto_pr:
                show("ok", "draft pull requests are opened automatically")
        except GitHubError as error:
            show("FAIL", str(error))
    folder = settings.db_path.resolve().parent
    writable = os.access(folder, os.W_OK)
    show("ok" if writable else "FAIL", f"state folder {folder}")

    limit = settings.max_cost_per_day
    try:
        path = settings.db_path
        with closing(Store(path, read_only=True) if path.exists() else Store(":memory:")) as spent:
            reached = 0 < limit <= spent.usage_today().cost
            show("warn" if reached else "ok", f"model cost: {spend_today(spent, limit)}")
    except sqlite3.Error as error:
        show("warn", f"cannot read what the models cost today: {error}")
    models = [settings.model, settings.backup_model]
    if settings.reading != "rules":
        models.append(settings.scan_model)
    for model in dict.fromkeys(filter(None, models)) if limit else []:
        if estimate_cost(model) is None:
            show("warn", f"INCI_MAX_COST_PER_DAY cannot count {model}, whose price is not known")

    channels = Notifier(settings, Redactor(settings.secrets)).channels
    if channels:
        show("ok", f"alerts go to {', '.join(channel.name for channel in channels)}")
        if settings.digest_hours:
            show("ok", f"a digest is sent every {settings.digest_hours:g} hours")
    else:
        show("warn", "no alert channel is set, e.g. DISCORD_WEBHOOK_URL; alerts go to the terminal")
    if live and not failed:
        try:
            start_session(settings, "Reply with OK.", []).send("Reply with OK.")
            show("ok", "the model answered")
        except LLMError as error:
            show("FAIL", str(error))
        for channel in channels:
            try:
                sent = channel.send_test()
                show("ok", f"test message sent to {channel.name}")
                reactions = Reactions(settings, store)
                if reactions.enabled and sent:
                    if reactions.read(sent.channel, sent.message) is None:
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
    store.set_ready(incident_id, result_of(diagnosis))
    print(service.redact(render_text(store.get(incident_id))))
    print("\n".join([f"\n{diagnosis.steps} steps", *usage_lines(store)]))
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


def draft_pull(settings: Settings, incident_id: int) -> int:
    """Propose a fix, show it, and open a draft pull request only after a yes."""

    def stop(message: str) -> int:
        print(printable(message), file=sys.stderr)
        return 1

    if not (settings.github_repo and settings.source_dir):
        return stop("Set INCI_GITHUB_REPO and INCI_SOURCE_DIR first.")
    if not settings.github_token.get_secret_value():
        return stop("INCI_GITHUB_TOKEN is not set. See docs/DEPLOY.md.")
    store = Store(settings.db_path) if settings.db_path.exists() else None
    incident = store.get(incident_id) if store else None
    if not incident or not (incident.result or {}).get("report"):
        return stop(f"Incident {incident_id} has no diagnosis to work from.")
    if incident.pull:
        return stop(f"Already drafted: {incident.pull}")
    if incident.verdict == "wrong":
        return stop("This diagnosis is marked wrong, so a fix based on it would be too.")

    service = Service(settings, store, session_factory=start_session)
    try:
        github = GitHub(settings)
        print(f"Working on a fix for incident {incident_id}...", flush=True)
        change = service.propose_fix(incident, github)
    except Declined as reason:
        print(printable(f"No code change proposed: {reason}"))
        return 0
    except (GitHubError, LLMError) as error:
        return stop(service.redact(str(error)))

    title, message, body = pull_text(change, incident, service.redact)
    print(printable(f"\n{title}\n\n{body}\n\n{change.diff()}\n"))
    if not github.private:
        print("This repository is public: everyone will be able to read all of the above.")
    try:
        answer = input(f"Open this as a draft pull request on {github.repo}? [y/N] ")
    except EOFError:
        answer = ""
    if answer.strip().lower() not in ("y", "yes"):
        print("Nothing was sent.")
        return 0
    try:
        url = github.open_draft(incident_id, change.after, title, message, body)
    except GitHubError as error:
        return stop(str(error))
    store.save_pull(incident_id, url)
    print(url)
    return 0


def serve_ui(settings: Settings, host: str, port: int, allow_remote: bool) -> int:
    """Serve the web page until Ctrl+C."""
    if not is_loopback(host) and not allow_remote:
        print(
            f"Refusing to listen on {host or 'every address'}: the page has no login. "
            "Use an SSH tunnel, or add --allow-remote if only people you trust can reach it.",
            file=sys.stderr,
        )
        return 2
    try:
        server = UIServer(settings, host, port)
    except OSError as error:
        reason = error.strerror or error
        print(f"Cannot listen on {host} port {port}: {reason}", file=sys.stderr)
        return 1
    with server:
        port = server.server_address[1]
        if not is_loopback(host):
            print("Warning: anyone who can reach this address can read your incidents.")
        print(f"Inci is at {server.url} (read-only, stop with Ctrl+C)")
        print("From another computer, run this there and open the same port on 127.0.0.1:")
        print(f"  ssh -N -L {port}:{server.tunnel_target} <server>", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print()
    return 0


def _port(text: str) -> int:
    port = int(text)
    if not 0 <= port <= 65535:
        raise ValueError
    return port


def main() -> None:
    parser = argparse.ArgumentParser(prog="inci", description="A read-only on-call agent.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("run", help="watch the logs and send alerts")
    check_parser = commands.add_parser("check", help="check settings and permissions")
    check_parser.add_argument(
        "--live",
        action="store_true",
        help="also call the model once and send a test to each channel",
    )
    latest_parser = commands.add_parser("investigate", help="diagnose the newest error in a log")
    latest_parser.add_argument("log")
    incidents_parser = commands.add_parser("incidents", help="list incidents, or show one")
    incidents_parser.add_argument("id", type=int, nargs="?")
    feedback_parser = commands.add_parser("feedback", help="say if a diagnosis was right")
    feedback_parser.add_argument("id", type=int)
    feedback_parser.add_argument("verdict", choices=["right", "wrong"])
    feedback_parser.add_argument("note", nargs="?", default="", help="what the cause really was")
    pull_parser = commands.add_parser("pr", help="draft a pull request with a fix")
    pull_parser.add_argument("id", type=int)
    commands.add_parser("stats", help="show how good the diagnoses were, and what they cost")
    ui_parser = commands.add_parser("ui", help="show incidents and costs in a local web page")
    ui_parser.add_argument("--host", default="127.0.0.1", help="address to listen on")
    ui_parser.add_argument("--port", type=_port, default=8765, help="0 picks a free one")
    ui_parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="allow a --host that other computers can reach; there is no login",
    )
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
    if args.command == "pr":
        raise SystemExit(draft_pull(settings, args.id))
    if args.command == "ui":
        raise SystemExit(serve_ui(settings, args.host, args.port, args.allow_remote))
    if args.command == "stats":
        exists = settings.db_path.exists()
        redact = Redactor(settings.secrets)
        limit = settings.max_cost_per_day
        print(stats(Store(settings.db_path), redact, limit) if exists else "No diagnoses yet.")
        return
    logs = settings.log_patterns or settings.journal_unit_names or settings.service_names
    if not (logs or settings.docker_patterns or settings.k8s_patterns):
        print(
            "Set INCI_LOG_FILES, INCI_JOURNAL_UNITS or a container setting first, "
            "then run: inci check",
            file=sys.stderr,
        )
        raise SystemExit(2)
    Service(settings, Store(settings.db_path)).run()
