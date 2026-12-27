import sys
import threading
import urllib.request
from types import SimpleNamespace

import httpx2
import pytest

from inci import cli
from inci.sources import JournalError, journald
from inci.store import Store
from inci.web import UIServer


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


def test_check_and_stats_show_what_today_cost(run, monkeypatch, tmp_path):
    monkeypatch.setenv("INCI_MAX_COST_PER_DAY", "5")
    monkeypatch.setenv("INCI_BACKUP_MODEL", "mystery-1")
    _, output = run("check")
    assert "[ok  ] model cost: Today (UTC): $0.0000 of the $5.00 daily limit" in output
    assert "cannot count mystery-1, whose price is not known" in output
    assert not (tmp_path / "inci.db").exists()
    Store(tmp_path / "inci.db").add_usage("scan", "a", 6.0)
    _, output = run("check")
    assert "[warn] model cost: Today (UTC): $6.00 of the $5.00 daily limit, limit reached" in output
    monkeypatch.setattr(sys, "argv", ["inci", "stats"])
    cli.main()


def test_check_survives_a_broken_database(run, tmp_path):
    (tmp_path / "inci.db").write_text("this is not a database, but it is long enough" * 50)
    assert "[warn] cannot read what the models cost today" in run("check")[1]


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.5", "::", "", "example.com"])
def test_ui_refuses_to_listen_for_others(run, monkeypatch, host):
    monkeypatch.setattr(cli, "UIServer", lambda *_: 1 / 0)
    code, output = run("ui", "--host", host)
    assert code == 2 and "--allow-remote" in output


@pytest.mark.parametrize("port", ["-1", "65536", "x"])
def test_ui_refuses_an_impossible_port(run, port):
    assert run("ui", "--port", port)[0] == 2


def test_ui_reports_a_port_in_use(run, make_settings):
    with UIServer(make_settings(), port=0) as other:
        port = other.server_address[1]
        code, output = run("ui", "--port", str(port))
    assert code == 1 and f"Cannot listen on 127.0.0.1 port {port}" in output


def test_ui_serves_until_ctrl_c(run, monkeypatch):
    serve = UIServer.serve_forever

    def ctrl_c(self):
        thread = threading.Thread(target=serve, args=(self, 0.01))
        thread.start()
        with urllib.request.urlopen(self.url) as page:
            assert b"Inci" in page.read()
        self.shutdown()
        thread.join()
        raise KeyboardInterrupt

    monkeypatch.setattr(UIServer, "serve_forever", ctrl_c)
    code, output = run("ui", "--port", "0")
    assert code == 0 and "http://127.0.0.1:" in output and "Warning" not in output
    port = output.split("http://127.0.0.1:")[1].split()[0]
    assert f"ssh -N -L {port}:127.0.0.1:{port} <server>" in output


def test_ui_can_be_opened_to_others_on_purpose(run, monkeypatch):
    monkeypatch.setattr(UIServer, "serve_forever", lambda _: None)
    code, output = run("ui", "--host", "0.0.0.0", "--port", "0", "--allow-remote")
    assert code == 0 and "Warning: anyone who can reach this address" in output
