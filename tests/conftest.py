import os

import pytest

from inci.config import Settings


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in list(os.environ):
        if name.startswith(("INCI_", "DISCORD_", "SLACK_", "TELEGRAM_", "PAGERDUTY_")) or name in (
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
        ):
            monkeypatch.delenv(name)


@pytest.fixture
def make_settings(tmp_path):
    def make(**values):
        values.setdefault("db_path", tmp_path / "inci.db")
        return Settings(_env_file=None, **values)

    return make
