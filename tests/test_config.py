from pathlib import Path

import pytest
from pydantic import ValidationError

from inci.config import Settings
from inci.redact import Redactor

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


@pytest.mark.parametrize("units", ["shop.service", "a@1.service, getty-x:y.socket,shop.service"])
def test_journal_units(make_settings, units):
    names = make_settings(journal_units=units).journal_unit_names
    assert names[0] in units and " " not in "".join(names)


@pytest.mark.parametrize(
    "units", ["shop*", "a b", "ok.service,--file=/etc/x", "$(id)", "a\nb", "é"]
)
def test_refuses_unsafe_journal_units(make_settings, units):
    with pytest.raises(ValidationError, match="write unit names"):
        make_settings(journal_units=units)


@pytest.mark.parametrize(
    "url", ["https://x.example/a", "http://127.0.0.1:8000/a", "http://localhost/a", ""]
)
def test_webhook_urls(make_settings, url):
    assert make_settings(webhook_url=url).webhook_url.get_secret_value() == url


@pytest.mark.parametrize(
    "url",
    [
        "http://x.example/a",
        "http://localhost.x.example/a",
        "http://127.0.0.1@x.example/a",
        "http://127.0.0.10/a",
        "ftp://localhost/a",
        "https://",
        "https://[private/a",
    ],
)
def test_refuses_webhooks_that_send_logs_in_the_clear(make_settings, url):
    with pytest.raises(ValidationError) as error:
        make_settings(webhook_url=url)
    assert "https://" in error.value.errors()[0]["msg"]
    assert "private" not in error.value.errors()[0]["msg"]


MAIL = {"smtp_host": "mail.example", "smtp_from": "inci@x.example", "smtp_to": "a@x.example"}


@pytest.mark.parametrize(
    "values",
    [
        {"slack_webhook_url": "http://hooks.slack.com/x"},
        {"telegram_bot_token": "12:abc"},
        {"telegram_chat_id": "5"},
        {"telegram_bot_token": "12:abc/../../x", "telegram_chat_id": "5"},
        {"smtp_host": "mail.example"},
        MAIL | {"smtp_to": "nobody"},
        MAIL | {"smtp_from": "a@x.example\nBcc: b@x.example"},
        MAIL | {"smtp_user": "u"},
        MAIL | {"smtp_user": "u", "smtp_password": "p", "smtp_tls": "none"},
        MAIL | {"smtp_tls": "maybe"},
        MAIL | {"smtp_port": 0},
        {"digest_hours": -1},
        {"digest_hours": "nan"},
    ],
)
def test_refuses_incomplete_or_unsafe_channels(make_settings, values):
    with pytest.raises(ValidationError):
        make_settings(**values)


def test_accepts_complete_channels(make_settings):
    settings = make_settings(**MAIL | {"smtp_to": "a@x.example, b@x.example"})
    assert settings.smtp_recipients == ["a@x.example", "b@x.example"]
    assert (settings.smtp_port, settings.smtp_tls, settings.digest_hours) == (587, "starttls", 0)
    local = {"smtp_host": "localhost", "smtp_user": "u", "smtp_password": "p", "smtp_tls": "none"}
    assert make_settings(**MAIL | local).smtp_user == "u"


def test_every_credential_is_scrubbed(make_settings):
    values = {
        "discord_webhook_url": "https://d.example/credential-1",
        "slack_webhook_url": "https://s.example/credential-2",
        "telegram_bot_token": "12345:credential-3",
        "telegram_chat_id": "5",
        "pagerduty_routing_key": "credential-4",
        "webhook_url": "https://w.example/credential-5",
        "webhook_secret": "credential-6",
        "smtp_password": "credential-7",
        "smtp_user": "u",
        **MAIL,
    }
    settings = make_settings(**values)
    text = Redactor(settings.secrets)(" ".join(values.values()))
    assert "credential-" not in text and "credential-" not in repr(settings)


def test_storm_settings(make_settings):
    settings = Settings(_env_file=TEMPLATE)
    assert (settings.storm_seconds, settings.storm_threshold) == (60, 5)
    for bad in ({"storm_seconds": -1}, {"storm_threshold": 0}):
        with pytest.raises(ValidationError):
            make_settings(**bad)


@pytest.mark.parametrize("value", [-1, "nan", "inf", "five"])
def test_the_cost_limit_must_be_an_amount(make_settings, value):
    assert make_settings().max_cost_per_day == 0
    with pytest.raises(ValidationError):
        make_settings(max_cost_per_day=value)
