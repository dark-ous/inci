import subprocess

import pytest

from inci.agent import tools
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


@pytest.fixture
def tree(app, box):
    for path in ("api/a.py", "api/v1/b.py", "web/c.ts", "web/d.tsx", "web/[id].ts", "dist/e.py"):
        file = app / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(f"name = '{path}'\n")
    return box


@pytest.mark.parametrize(
    "args,expected",
    [
        ({}, "main.py api/a.py api/v1/b.py web/[id].ts web/c.ts web/d.tsx"),
        ({"directory": "api"}, "api/a.py api/v1/b.py"),
        ({"directory": "./api/v1/"}, "api/v1/b.py"),
        ({"glob": "*.py"}, "main.py api/a.py api/v1/b.py"),
        ({"glob": "**/*.py"}, "main.py api/a.py api/v1/b.py"),
        ({"glob": "api/*.py"}, "api/a.py"),
        ({"glob": "api/**"}, "api/a.py api/v1/b.py"),
        ({"glob": "web/**/*.{ts,tsx}"}, "web/[id].ts web/c.ts web/d.tsx"),
        ({"glob": "?.ts"}, "web/c.ts"),
        ({"glob": "[id].ts"}, "web/[id].ts"),
        ({"directory": "web", "glob": "*.py"}, "no files"),
    ],
)
def test_source_filters(tree, args, expected):
    output, failed = tree.run("list_source", args)
    assert not failed and set(output.splitlines()) - {"link.txt"} == (
        {expected} if expected == "no files" else set(expected.split())
    )


def test_search_uses_the_filters(tree):
    assert tree.run("search_source", {"text": "name", "directory": "api", "glob": "a.*"}) == (
        "api/a.py:1: name = 'api/a.py'",
        False,
    )


@pytest.mark.parametrize("tool", ["list_source", "search_source"])
@pytest.mark.parametrize("directory", ["..", "/etc", ".git", "secrets", "missing", "main.py", "\0"])
def test_refuses_unsafe_directories(tree, app, tool, directory):
    (app / ".git").mkdir()
    (app / "secrets").mkdir()
    text = {"text": "name"} if tool == "search_source" else {}
    assert tree.run(tool, {"directory": directory, **text})[1]


def test_large_trees_are_complete_or_say_so(app, box):
    folder = app / "many"
    folder.mkdir()
    for number in range(2500):
        (folder / f"f{number:04}.py").write_text("x = 1\n")
    (app / "zoo").mkdir()
    (app / "zoo" / "last.py").write_text("needle = 1\n")
    listing, _ = box.run("list_source", {})
    assert listing.startswith("[2503 files, only ") and len(listing) <= MAX_OUTPUT
    assert box.run("list_source", {"directory": "zoo"})[0] == "zoo/last.py"
    assert box.run("search_source", {"text": "needle"})[0] == "zoo/last.py:1: needle = 1"
    found, _ = box.run("search_source", {"text": "x = 1"})
    assert found.startswith("[2500 matches, only 60 shown;")


def test_a_search_that_runs_out_of_time_says_so(tree, monkeypatch):
    monkeypatch.setattr(tools, "SEARCH_SECONDS", -1)
    monkeypatch.setattr(tools, "MAX_SCAN", 1)
    # The first file is an unreadable link, so the second one ends the batch.
    assert "only 2 of 7 files searched" in tree.run("search_source", {"text": "nothing"})[0]


def test_regular_expressions(box, tmp_path):
    log = {"path": str(tmp_path / "app.log")}
    output, failed = box.run("search_log", {**log, "text": r"^LINE 49[89]$", "regex": True})
    assert not failed and output.splitlines()[1:] == ["line 498", "line 499"]
    assert box.run("search_log", {**log, "text": "line 49."})[0].startswith("0 matching")
    found = box.run("search_source", {"text": r"port\s*=\s*\d+", "regex": True})
    assert found == ("main.py:2: PORT = 80", False)
    for name, args in (("search_log", log), ("search_source", {})):
        output, failed = box.run(name, {**args, "text": "(oops", "regex": True})
        assert failed and "invalid regular expression" in output


def test_a_runaway_regular_expression_is_stopped(box, tmp_path, monkeypatch):
    monkeypatch.setattr(tools, "REGEX_SECONDS", 0.5)
    (tmp_path / "app.log").write_text("a" * 60 + "!\n")
    args = {"path": str(tmp_path / "app.log"), "text": "(a+)+$", "regex": True}
    output, failed = box.run("search_log", args)
    assert failed and "too slow" in output
