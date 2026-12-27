from pathlib import Path

import pytest
from pydantic import ValidationError

from inci.config import Settings

TEMPLATE = Path(__file__).parent.parent / ".env.example"


def test_env_template_loads():
    settings = Settings(_env_file=TEMPLATE)
    assert settings.model == "claude-opus-5-6"
    assert settings.log_patterns == ["/var/log/myapp/*.log"]
    assert settings.source_dir is None


def test_provider_picks_model_and_key(make_settings):
    settings = make_settings(provider="gemini", gemini_api_key="g", anthropic_api_key="a")
    assert (settings.model, settings.api_key) == ("gemini-3.8-flash", "g")
    assert make_settings(model_override="custom").model == "custom"


def test_rejects_relative_logs_and_plain_http(make_settings):
    with pytest.raises(ValidationError):
        make_settings(log_files="app.log")
    with pytest.raises(ValidationError):
        make_settings(discord_webhook_url="http://example.com")


def test_keys_do_not_appear_in_repr(make_settings):
    assert "topsecret" not in repr(make_settings(anthropic_api_key="topsecret"))


def test_storm_settings(make_settings):
    settings = Settings(_env_file=TEMPLATE)
    assert (settings.storm_seconds, settings.storm_threshold) == (60, 5)
    for bad in ({"storm_seconds": -1}, {"storm_threshold": 0}):
        with pytest.raises(ValidationError):
            make_settings(**bad)
