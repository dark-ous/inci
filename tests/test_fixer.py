import base64
import json

import httpx2
import pytest

from inci import cli
from inci.detector import make_event
from inci.fixer import Declined, Edit, Fix, check_fix, printable, propose, pull_text
from inci.github import GitHub, GitHubError
from inci.llm import LLMError, ToolCall, Turn
from inci.redact import Redactor
from inci.store import Store
from inci.tools import Toolbox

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

            def session(settings, system, tools):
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


def test_text_is_made_safe(github, world):
    change = check_fix(Fix(**GOOD), github, "app")
    title, message, _ = pull_text(change, world.store.get(world.id), Redactor())
    assert message.startswith(title)
    assert printable("a\x1b[2J\u202eb\n") == "a<U+001B>[2J<U+202E>b\n"
    assert issubclass(Declined, Exception)
