import subprocess

import pytest

from inci.agent.tools import MAX_OUTPUT, Toolbox
from inci.redact import Redactor


@pytest.fixture
def app(tmp_path):
    source = tmp_path / "app"
    source.mkdir()
    (source / "main.py").write_text("import os\nPORT = 80\n")
    (source / ".env").write_text("DB=postgres\n")
    (source / "secrets.yml").write_text("x: y\n")
    (tmp_path / "outside.txt").write_text("private")
    (source / "link.txt").symlink_to(tmp_path / "outside.txt")
    return source


@pytest.fixture
def box(tmp_path, app, make_settings):
    log = tmp_path / "app.log"
    log.write_text("".join(f"line {n}\n" for n in range(500)) + "token=abcdef failed\n")
    settings = make_settings(source_dir=app, services="shop.service")
    return Toolbox(settings, lambda: [str(log)], Redactor())


def test_reads_allowed_log_and_redacts(box, tmp_path):
    output, failed = box.run("read_log", {"path": str(tmp_path / "app.log"), "lines": 2})
    assert (output, failed) == ("line 499\ntoken=[REDACTED] failed", False)
    output, _ = box.run(
        "read_log", {"path": str(tmp_path / "app.log"), "around": "line 100", "lines": 3}
    )
    assert output.splitlines() == ["line 99", "line 100", "line 101"]


@pytest.mark.parametrize("path", ["/etc/passwd", "../app.log", ""])
def test_refuses_other_logs(box, path):
    assert box.run("read_log", {"path": path})[1]


@pytest.mark.parametrize(
    "path", ["../outside.txt", "/etc/passwd", "link.txt", ".env", "secrets.yml", ".git/config"]
)
def test_refuses_unsafe_source_paths(box, path):
    output, failed = box.run("read_source", {"path": path})
    assert failed and "private" not in output


def test_listing_and_search_hide_sensitive_files(box):
    listing, _ = box.run("list_source", {})
    assert "main.py" in listing and ".env" not in listing and "secrets" not in listing
    assert box.run("search_source", {"text": "postgres"})[0] == "no matches"
    assert box.run("search_source", {"text": "port ="})[0] == "main.py:2: PORT = 80"


@pytest.mark.parametrize(
    "name,args",
    [
        ("rm", {}),
        ("read_log", {}),
        ("read_source", {"path": "main.py", "lines": 9999}),
        ("service_status", {"name": "ssh.service"}),
    ],
)
def test_bad_calls_become_errors(box, name, args):
    assert box.run(name, args)[1]


def test_git_tools(app, make_settings):
    def git(*args):
        identity = ["-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(["git", "-C", app, *identity, *args], check=True, capture_output=True)

    git("init")
    git("add", "-A", "-f")
    git("commit", "-m", "change port")
    box = Toolbox(make_settings(source_dir=app), lambda: [], Redactor())
    commits, failed = box.run("recent_commits", {})
    assert not failed and "change port" in commits
    diff, failed = box.run("show_commit", {"commit": commits.split()[0]})
    assert not failed and "+PORT = 80" in diff
    assert "postgres" not in diff and "x: y" not in diff
    assert box.run("show_commit", {"commit": "--output=/tmp/x"})[1]


def test_output_is_bounded(tmp_path, make_settings):
    log = tmp_path / "big.log"
    log.write_text("x" * 100_000)
    box = Toolbox(make_settings(), lambda: [str(log)], Redactor())
    assert len(box.run("read_log", {"path": str(log)})[0]) < MAX_OUTPUT + 100
    assert "disk /" in box.run("system_status", {})[0]
