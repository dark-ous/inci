"""The few GitHub calls needed to open one draft pull request. Nothing on this server changes."""

import base64
import secrets
from dataclasses import dataclass
from urllib.parse import quote

import httpx2

from ..config import Settings

MAX_FILE = 500_000


class GitHubError(Exception):
    pass


@dataclass(frozen=True)
class File:
    text: str
    mode: str


class GitHub:
    """One repository, seen at the newest commit of its default branch."""

    def __init__(self, settings: Settings, client: httpx2.Client | None = None):
        self.repo = settings.github_repo
        self._client = client or httpx2.Client(timeout=20)
        self._headers = {
            "Authorization": f"Bearer {settings.github_token.get_secret_value()}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        about = self._call("GET", "")
        self.base = about["default_branch"]
        self.private = about["private"]
        self.can_push = about.get("permissions", {}).get("push", False)
        ref = self._call("GET", f"/git/ref/heads/{quote(self.base)}")
        self.commit = ref["object"]["sha"]
        tree = self._call("GET", f"/git/trees/{self.commit}?recursive=1")
        self._tree_sha = tree["sha"]
        self._complete = not tree.get("truncated")
        self._entries = {item["path"]: item for item in tree["tree"]}

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        url = f"https://api.github.com/repos/{self.repo}{path}"
        try:
            response = self._client.request(method, url, json=body, headers=self._headers)
            data = response.json()
        except (httpx2.HTTPError, ValueError) as error:
            raise GitHubError(f"GitHub unreachable: {type(error).__name__}") from None
        if response.status_code >= 300:
            hint = " (check the token's repository and permissions)"
            message = str(data.get("message", ""))[:200]
            extra = hint if response.status_code in (401, 403, 404) else ""
            raise GitHubError(f"GitHub returned HTTP {response.status_code}: {message}{extra}")
        return data

    def read(self, path: str) -> File | None:
        """A text file, or None if it does not exist."""
        entry = self._entries.get(path)
        if entry is None:
            if not self._complete:
                raise GitHubError("the repository is too large to list")
            return None
        if entry["type"] != "blob" or entry["mode"] not in ("100644", "100755"):
            raise GitHubError(f"{path} is not a normal file")
        if entry.get("size", 0) > MAX_FILE:
            raise GitHubError(f"{path} is too large to edit")
        blob = self._call("GET", f"/git/blobs/{entry['sha']}")
        try:
            return File(base64.b64decode(blob["content"]).decode("utf-8"), entry["mode"])
        except UnicodeDecodeError:
            raise GitHubError(f"{path} is not a text file") from None

    def open_draft(
        self, incident_id: int, files: dict[str, File], title: str, message: str, body: str
    ) -> str:
        """Commit the files to a new branch and open a draft pull request. Returns its URL."""
        entries = [
            {"path": path, "mode": file.mode, "type": "blob", "content": file.text}
            for path, file in files.items()
        ]
        tree = self._call("POST", "/git/trees", {"base_tree": self._tree_sha, "tree": entries})
        commit = self._call(
            "POST",
            "/git/commits",
            {"message": message, "tree": tree["sha"], "parents": [self.commit]},
        )
        branch = f"inci/incident-{incident_id}-{secrets.token_hex(3)}"
        self._call("POST", "/git/refs", {"ref": f"refs/heads/{branch}", "sha": commit["sha"]})
        try:
            pull = self._call(
                "POST",
                "/pulls",
                {"title": title, "head": branch, "base": self.base, "body": body, "draft": True},
            )
        except GitHubError as error:
            raise GitHubError(
                f"{error}\nThe branch {branch} was created. Open the pull request yourself at "
                f"https://github.com/{self.repo}/compare/{self.base}...{branch}"
            ) from None
        return pull["html_url"]
