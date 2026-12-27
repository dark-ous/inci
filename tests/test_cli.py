import sys
from types import SimpleNamespace

import httpx2
import pytest

from inci import cli
from inci.sources import JournalError, journald


@pytest.fixture
def run(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)

    def go(*args):
        monkeypatch.setattr(sys, "argv", ["inci", *args])
        with pytest.raises(SystemExit) as stop:
            cli.main()
        output = capsys.readouterr()
        return stop.value.code, output.out + output.err

    return go


def test_check_reports_missing_key_and_logs(run):
    code, output = run("check", "--live")
    assert code == 1
    assert "ANTHROPIC_API_KEY is not set" in output and "matches no files" in output


def test_check_passes_and_warns_about_write_access(run, monkeypatch, tmp_path):
    (tmp_path / "app.log").touch()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "secret-value")
    monkeypatch.setenv("INCI_LOG_FILES", str(tmp_path / "*.log"))
    code, output = run("check")
    assert code == 0 and "can also write" in output and "secret-value" not in output


def test_bad_settings_do_not_print_values(run, monkeypatch):
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "http://discord/secret-value")
    code, output = run("check")
    assert code == 2 and "DISCORD_WEBHOOK_URL" in output and "secret-value" not in output


def test_check_shows_systemd_and_channels(run, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "secret-value")
    monkeypatch.setenv("INCI_JOURNAL_UNITS", "shop.service,other.service,closed.service")
    monkeypatch.setenv("INCI_SERVICES", "shop.service,other.service,down.service")
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.example/secret-value")
    monkeypatch.setenv("PAGERDUTY_ROUTING_KEY", "secret-value")
    monkeypatch.setenv("INCI_DIGEST_HOURS", "24")

    def journalctl(unit, *_, limit=0):
        if "closed" in unit:
            raise JournalError("journalctl failed: insufficient permissions")
        return (b'{"__CURSOR":"c"}\n' if "shop" in unit else b""), False

    def state(name):
        load = "not-found" if "other" in name else "loaded"
        active = "failed" if "down" in name else "active"
        return journald.ServiceState(name, load, active, "running", "success", 0, "0", "a")

    monkeypatch.setattr(journald, "_journalctl", journalctl)
    monkeypatch.setattr(cli, "service_state", state)
    code, output = run("check")
    assert code == 1 and "secret-value" not in output and "INCI_LOG_FILES" not in output
    for expected in (
        "[ok  ] can read journal:shop.service",
        "[warn] journal:other.service has no entries",
        "[FAIL] cannot read journal:closed.service: journalctl failed: insufficient permissions",
        "[ok  ] can check service shop.service: active (running)",
        "[warn] there is no service other.service",
        "[warn] service down.service failed: unknown reason",
        "[ok  ] alerts go to Slack, PagerDuty",
        "[ok  ] a digest is sent every 24 hours",
    ):
        assert expected in output


def test_live_check_tests_every_channel(run, monkeypatch, tmp_path):
    (tmp_path / "app.log").touch()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "secret-value")
    monkeypatch.setenv("INCI_LOG_FILES", str(tmp_path / "*.log"))
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.example/x")
    monkeypatch.setenv("INCI_WEBHOOK_URL", "https://w.example/x")

    def request(self, method, url, **content):
        return httpx2.Response(404 if "hooks" in url else 200)

    monkeypatch.setattr(httpx2.Client, "request", request)
    monkeypatch.setattr(cli, "start_session", lambda *_: SimpleNamespace(send=lambda _: None))
    code, output = run("check", "--live")
    assert code == 1 and "[FAIL] Slack returned HTTP 404" in output
    assert "[ok  ] test message sent to webhook" in output


def test_run_needs_something_to_watch(run):
    code, output = run("run")
    assert code == 2 and "INCI_JOURNAL_UNITS" in output


def test_investigate_refuses_unlisted_log(run, tmp_path):
    (tmp_path / "other.log").write_text("ERROR x\n")
    assert run("investigate", str(tmp_path / "other.log"))[0] == 2


def test_incidents_without_database(run):
    assert run("incidents") == (0, "No incidents yet.\n")
