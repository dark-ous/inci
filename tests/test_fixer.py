import base64
import json
import os
import shutil

import httpx2
import pytest

from inci import cli
from inci.agent.tools import Toolbox
from inci.llm import LLMError, ToolCall, Turn
from inci.pr import fixer
from inci.pr.fixer import Declined, Edit, Fix, check_fix, printable, propose, pull_text
from inci.pr.github import GitHub, GitHubError
from inci.redact import Redactor
from inci.service import Service
from inci.sources.detector import make_event
from inci.store import Store

CODE = "def average(total, count):\n    return total / count\n"
REPORT = {
    "title": "t",
    "category": "code_bug",
    "root_cause": "count is zero. Closes #5 @someone",
    "confidence": "high",
    "evidence": [{"source": "app.log", "quote": "private log line"}],
    "suggested_fix": "Check for zero.",
}
GOOD = {
    "title": "Handle an empty order list",
    "explanation": "It divided by zero.",
    "how_to_test": "Open /average/500.",
    "edits": [
        {
            "path": "shop.py",
            "old_text": "    return total / count",
            "new_text": "    return total / count if count else 0",
        }
    ],
}


class FakeGitHub:
    def __init__(self, files=None, private=True, refuse=None):
        self.files = files or {"app/shop.py": (CODE, "100755")}
        self.private, self.refuse, self.posted = private, refuse, []

    def __call__(self, request):
        assert request.headers["authorization"] == "Bearer gh-token"
        path = request.url.path.removeprefix("/repos/me/shop")
        if request.method == "POST":
            body = json.loads(request.content)
            self.posted.append((path, body))
            if path == self.refuse:
                return httpx2.Response(422, json={"message": "Draft not supported"})
            return httpx2.Response(201, json={"sha": "new", "html_url": "https://github/pull/1"})
        if path == "":
            return httpx2.Response(200, json={"default_branch": "main", "private": self.private})
        if path == "/git/ref/heads/main":
            return httpx2.Response(200, json={"object": {"sha": "c1"}})
        if path == "/git/trees/c1":
            tree = [
                {"path": p, "mode": mode, "type": "blob", "sha": p.replace("/", "_"), "size": 1}
                for p, (_, mode) in self.files.items()
            ]
            return httpx2.Response(200, json={"sha": "t1", "tree": tree, "truncated": False})
        for name, (text, _) in self.files.items():
            if path == "/git/blobs/" + name.replace("/", "_"):
                content = base64.encodebytes(text.encode()).decode()
                return httpx2.Response(200, json={"content": content})
        return httpx2.Response(404, json={"message": "Not Found"})

    def connect(self, make_settings):
        settings = make_settings(github_repo="me/shop", github_token="gh-token")
        return GitHub(settings, httpx2.Client(transport=httpx2.MockTransport(self)))


@pytest.fixture
def github(make_settings):
    return FakeGitHub().connect(make_settings)


def fix(*edits):
    return Fix(**GOOD | {"edits": [Edit(path=p, old_text=o, new_text=n) for p, o, n in edits]})


def test_applies_a_good_fix_and_keeps_the_file_mode(github):
    change = check_fix(Fix(**GOOD), github, "app")
    assert change.after["app/shop.py"].text == CODE.replace("/ count", "/ count if count else 0")
    assert change.after["app/shop.py"].mode == "100755"
    assert "+    return total / count if count else 0" in change.diff()


def test_can_add_a_file(github):
    change = check_fix(fix(("new/test_shop.py", "", "x = 1\n")), github, "app")
    assert "/dev/null" in change.diff() and "app/new/test_shop.py" in change.after


@pytest.mark.parametrize(
    "edit",
    [
        ("../other.py", "", "x"),
        ("/etc/passwd", "", "x"),
        (".github/workflows/ci.yml", "", "x"),
        ("a/.env", "", "x"),
        ("secrets.yml", "", "x"),
        ("prod.tfvars", "", "x"),
        ("kubeconfig", "", "x"),
        ("missing.py", "a", "b"),
        ("shop.py", "", "x"),
        ("shop.py", "not there", "x"),
        ("shop.py", "count", "x"),
        ("shop.py", "total / count", "total / count"),
        ("shop.py", "total / count", "total / ("),
        ("shop.py", "total / count", 'login(password="[REDACTED]")'),
        ("big.txt", "", "x\n" * 201),
    ],
)
def test_refuses_bad_edits(github, edit):
    with pytest.raises(ValueError):
        check_fix(fix(edit), github, "app")


@pytest.mark.parametrize(
    "name,good,bad",
    [
        ("a.json", '{"a": 1}\n', '{"a": 1,}\n'),
        ("a.toml", "a = 1\n", "a = \n"),
        ("a.py", "a = 1\n", "a = (\n"),
    ],
)
def test_checks_the_syntax(make_settings, name, good, bad):
    target = FakeGitHub({name: ("old\n" if name == "a.py" else good, "100644")})
    github = target.connect(make_settings)
    assert check_fix(fix((f"new-{name}", "", good)), github).after
    with pytest.raises(ValueError, match=f"new-{name} would not be valid"):
        check_fix(fix((f"new-{name}", "", bad)), github)
    with pytest.raises(ValueError, match="would not be valid"):
        check_fix(fix((name, target.files[name][0], bad)), github)


def test_a_dialect_can_still_be_fixed(make_settings):
    """tsconfig.json may have comments, so it was never valid JSON."""
    files = {"tsconfig.json": ('{\n  // strict\n  "a": 1\n}\n', "100644")}
    github = FakeGitHub(files).connect(make_settings)
    assert check_fix(fix(("tsconfig.json", '"a": 1', '"a": 2')), github).after


def test_deeply_nested_json_is_refused_not_a_crash(github):
    with pytest.raises(ValueError):
        check_fix(fix(("deep.json", "", "[" * 100_000)), github)


@pytest.fixture
def programs(tmp_path, monkeypatch):
    """Stand-ins for programs that may not be installed here."""
    folder = tmp_path / "bin"
    folder.mkdir()
    monkeypatch.setenv("PATH", str(folder))

    def install(name, script):
        (folder / name).write_text(f"#!/bin/sh\n{script}\n")
        (folder / name).chmod(0o755)

    return install


JS_ERROR = """echo "$2:3" >&2; echo "SyntaxError: Unexpected token" >&2; exit 1"""


@pytest.mark.parametrize("name", ["a.js", "a.mjs", "a.cjs", "a.go"])
def test_other_languages_are_skipped_without_their_program(programs, github, name):
    assert check_fix(fix((name, "", "const (")), github).after


def test_uses_node_and_gofmt_if_present(programs, github):
    programs("node", JS_ERROR)
    programs("gofmt", 'echo "<standard input>:2:1: expected declaration" >&2; exit 2')
    with pytest.raises(ValueError, match=r"valid JavaScript: SyntaxError: .* \(line 3\)"):
        check_fix(fix(("a.js", "", "x")), github)
    with pytest.raises(ValueError, match="valid Go: .*expected declaration"):
        check_fix(fix(("a.go", "", "x")), github)


@pytest.mark.parametrize("script", ["echo 'node: out of memory' >&2; exit 134", "exec sleep 5"])
def test_a_broken_checker_does_not_block_a_fix(programs, github, monkeypatch, script):
    monkeypatch.setattr(fixer, "CHECK_SECONDS", 0.2)
    monkeypatch.setenv("PATH", os.environ["PATH"] + os.pathsep + os.defpath)
    programs("node", script)
    programs("gofmt", script)
    assert check_fix(fix(("a.mjs", "", "x"), ("a.go", "", "x")), github).after


def test_checkers_do_not_inherit_the_environment(programs, github, monkeypatch, tmp_path):
    monkeypatch.setenv("INCI_GITHUB_TOKEN", "gh-token")
    seen = tmp_path / "seen"
    programs("gofmt", f"export -p > {seen}")
    check_fix(fix(("a.go", "", "x")), github)
    assert "PATH" in seen.read_text() and "gh-token" not in seen.read_text()


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")
def test_with_the_real_node(github):
    for name, text in [
        ("a.js", 'import a from "a";\nexport const b = await a();\n'),
        ("a.js", 'const a = require("a");\n'),
        ("a.js", "const a = <div />;\n"),  # JSX, which only a bundler understands
        ("a.cjs", "process.exit(1);\n"),  # not run
    ]:
        assert check_fix(fix((name, "", text)), github).after
    with pytest.raises(ValueError, match=r"SyntaxError.*line 2"):
        check_fix(fix(("a.js", "", "let a;\nconst b = (;\n")), github)


def test_refuses_too_many_files_and_links(github, make_settings):
    with pytest.raises(ValueError):
        check_fix(fix(*((f"f{n}.txt", "", "x") for n in range(6))), github)
    linked = FakeGitHub({"link.py": ("target", "120000")}).connect(make_settings)
    with pytest.raises(ValueError):
        check_fix(fix(("link.py", "target", "x")), linked)


@pytest.fixture
def world(tmp_path, make_settings, monkeypatch):
    source = tmp_path / "app"
    source.mkdir()
    (source / "shop.py").write_text(CODE)
    settings = make_settings(
        source_dir=source, github_repo="me/shop", github_folder="app", github_token="gh-token"
    )
    store = Store(settings.db_path)
    event = make_event("app.log", ["ERROR ZeroDivisionError password=hunter22"])
    incident_id, _ = store.record(event, 60)
    store.set_ready(incident_id, {"report": REPORT})

    class World:
        fake, sent = FakeGitHub(private=False), []
        turns = [[ToolCall("1", "read_source", {"path": "shop.py"})]]

        def run(self, *answer, reply="n"):
            turns = [*self.turns, *([a] for a in answer)]

            def session(settings, system, tools, model=""):
                self.tools = [tool.name for tool in tools]
                return self

            self.send = lambda text="", results=None: (
                self.sent.append((text, results or [])),
                Turn("", turns.pop(0) if turns else []),
            )[1]
            monkeypatch.setattr(cli, "start_session", session)
            monkeypatch.setattr(cli, "GitHub", lambda _: self.fake.connect(make_settings))
            monkeypatch.setattr("builtins.input", lambda _: reply)
            return cli.draft_pull(settings, incident_id)

    world = World()
    world.store, world.id, world.sent = store, incident_id, []
    return world


PROPOSAL = ToolCall("2", "propose_fix", GOOD)


def test_nothing_is_sent_without_a_yes(world, capsys):
    assert world.run(PROPOSAL, reply="") == 0
    out = capsys.readouterr().out
    assert "+    return total / count if count else 0" in out and "repository is public" in out
    assert world.fake.posted == [] and "submit_report" not in world.tools
    assert "hunter22" not in world.sent[0][0]


def test_opens_a_draft_after_a_yes(world, capsys):
    assert world.run(PROPOSAL, reply="y") == 0
    (_, tree), (_, commit), (_, ref), (_, pull) = world.fake.posted
    assert tree["base_tree"] == "t1" and tree["tree"][0]["path"] == "app/shop.py"
    assert commit["parents"] == ["c1"]
    assert ref["ref"].startswith(f"refs/heads/inci/incident-{world.id}-")
    assert pull["draft"] is True and pull["base"] == "main"
    # It must not leak log lines, notify people or close issues.
    assert "private log line" not in pull["body"] and "ZeroDivisionError" not in pull["body"]
    assert "#5" not in pull["body"] and "@someone" not in pull["body"]
    assert world.store.get(world.id).pull == "https://github/pull/1"
    assert world.run(PROPOSAL, reply="y") == 1  # only one per incident
    assert len(world.fake.posted) == 4


def test_model_gets_a_second_chance(world):
    bad = ToolCall("2", "propose_fix", GOOD | {"edits": [{"path": "x", "old_text": "a"}]})
    assert world.run(bad, PROPOSAL, reply="y") == 0
    assert world.sent[2][1][0].is_error and len(world.fake.posted) == 4


def test_model_may_decline(world, capsys):
    assert world.run(ToolCall("2", "cannot_fix", {"reason": "Free some disk space."})) == 0
    assert "Free some disk space." in capsys.readouterr().out and world.fake.posted == []


def test_wrong_diagnosis_is_refused(world):
    world.store.set_feedback(world.id, "wrong")
    assert world.run(PROPOSAL, reply="y") == 1 and world.fake.posted == []


def test_failure_names_the_branch(world, capsys):
    world.fake.refuse = "/pulls"
    assert world.run(PROPOSAL, reply="y") == 1
    error = capsys.readouterr().err
    assert "Draft not supported" in error and "/compare/main...inci/incident-" in error


def test_gives_up_and_hides_the_token(world, make_settings):
    incident = world.store.get(world.id)
    box = Toolbox(make_settings(), lambda: [], Redactor())
    github = world.fake.connect(make_settings)

    class Silent:
        def send(self, text="", results=None):
            return Turn("", [])

    with pytest.raises(LLMError):
        propose(Silent(), box, Redactor(), incident, github, "", 2)
    client = httpx2.Client(transport=httpx2.MockTransport(lambda r: httpx2.Response(401, json={})))
    with pytest.raises(GitHubError) as error:
        GitHub(make_settings(github_repo="me/shop", github_token="gh-token"), client)
    assert "gh-token" not in str(error.value)


@pytest.fixture
def auto(world, make_settings, monkeypatch, tmp_path):
    """The running service, with a diagnosis that has just been made."""

    class Inbox:
        alerts, pulls = [], []

        def send(self, incident):
            self.alerts.append(incident.id)

        def send_pull(self, incident_id, url):
            self.pulls.append((incident_id, url))

    def start(*answer, report=REPORT, **settings):
        world.store.set_ready(world.id, {"report": report})
        turns = [[a] for a in answer]

        class Model:
            def send(self, text="", results=None):
                return Turn("", turns.pop(0) if turns else [])

        values = {
            "source_dir": tmp_path / "app",
            "github_repo": "me/shop",
            "github_folder": "app",
            "github_token": "gh-token",
        }
        service = Service(
            make_settings(**values | settings),
            world.store,
            Inbox(),
            lambda *args: Model(),
            lambda _: world.fake.connect(make_settings),
        )
        service.tick()
        return service

    Inbox.alerts, Inbox.pulls = [], []
    start.inbox = Inbox
    return start


def test_drafts_by_itself_after_the_alert(auto, world):
    auto(PROPOSAL)
    assert auto.inbox.alerts == [world.id]
    assert auto.inbox.pulls == [(world.id, "https://github/pull/1")]
    (_, _), (_, commit), _, (_, pull) = world.fake.posted
    assert pull["draft"] is True and "[skip ci]" in commit["message"]
    # Nobody read this before it went out, and the repository is public.
    assert "count is zero" not in pull["body"]
    assert world.store.get(world.id).pull


@pytest.mark.parametrize(
    "report,settings",
    [
        ({}, {"auto_pr": False}),
        ({}, {"github_token": ""}),
        ({}, {"max_prs_per_day": 0}),
        ({"confidence": "medium"}, {}),
        ({"evidence": []}, {}),
        ({"category": "resource_exhaustion"}, {}),
    ],
)
def test_does_not_draft_by_itself(auto, world, report, settings):
    auto(PROPOSAL, report=REPORT | report, **settings)
    assert auto.inbox.alerts == [world.id] and world.fake.posted == []


def test_one_pull_request_per_error(auto, world):
    auto(PROPOSAL)
    world.store._clock = lambda: 9e9
    event = make_event("app.log", ["ERROR ZeroDivisionError password=hunter22"])
    world.id, is_new = world.store.record(event, 60)
    assert is_new
    auto(PROPOSAL)
    assert len(auto.inbox.alerts) == 2 and len(auto.inbox.pulls) == 1
    assert "already has a pull request" in world.store.get(world.id).draft


def test_declined_or_failed_drafts_are_tried_once(auto, world):
    service = auto(ToolCall("2", "cannot_fix", {"reason": "Run the migration."}))
    assert "Run the migration." in world.store.get(world.id).draft
    service.tick()
    assert world.store.next_draft() is None and world.fake.posted == []


def test_text_is_made_safe(github, world):
    change = check_fix(Fix(**GOOD), github, "app")
    title, message, _ = pull_text(change, world.store.get(world.id), Redactor())
    assert message.startswith(title)
    assert printable("a\x1b[2J\u202eb\n") == "a<U+001B>[2J<U+202E>b\n"
    assert issubclass(Declined, Exception)
