import sys

import pytest

from inci import cli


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


def test_investigate_refuses_unlisted_log(run, tmp_path):
    (tmp_path / "other.log").write_text("ERROR x\n")
    assert run("investigate", str(tmp_path / "other.log"))[0] == 2


def test_incidents_without_database(run):
    assert run("incidents") == (0, "No incidents yet.\n")
