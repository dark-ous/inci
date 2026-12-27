"""Settings, read from the environment or a .env file."""

import re
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Used when the main model is overloaded, out of quota or too slow.
BACKUP_MODELS = {"claude": "claude-haiku-5-5", "gemini": "gemini-3.5-flash-lite"}
DEFAULT_MODELS = {"claude": "claude-opus-5-6", "gemini": "gemini-3.8-flash"}

_UNIT = re.compile(r"[A-Za-z0-9_.@:-]+")
_LOOPBACK = ("127.0.0.1", "localhost")


def _split(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_ignore_empty=True, extra="ignore", populate_by_name=True
    )

    provider: Literal["claude", "gemini"] = Field("claude", validation_alias="INCI_PROVIDER")
    model_override: str = Field("", validation_alias="INCI_MODEL")
    anthropic_api_key: SecretStr = Field(SecretStr(""), validation_alias="ANTHROPIC_API_KEY")
    gemini_api_key: SecretStr = Field(SecretStr(""), validation_alias="GEMINI_API_KEY")
    backup_model_override: str = Field("", validation_alias="INCI_BACKUP_MODEL")
    discord_webhook_url: SecretStr = Field(SecretStr(""), validation_alias="DISCORD_WEBHOOK_URL")

    discord_bot_token: SecretStr = Field(SecretStr(""), validation_alias="DISCORD_BOT_TOKEN")
    slack_webhook_url: SecretStr = Field(SecretStr(""), validation_alias="SLACK_WEBHOOK_URL")
    telegram_bot_token: SecretStr = Field(SecretStr(""), validation_alias="TELEGRAM_BOT_TOKEN")
    telegram_chat_id: str = Field("", validation_alias="TELEGRAM_CHAT_ID")
    pagerduty_routing_key: SecretStr = Field(
        SecretStr(""), validation_alias="PAGERDUTY_ROUTING_KEY"
    )
    webhook_url: SecretStr = Field(SecretStr(""), validation_alias="INCI_WEBHOOK_URL")
    webhook_secret: SecretStr = Field(SecretStr(""), validation_alias="INCI_WEBHOOK_SECRET")
    smtp_host: str = Field("", validation_alias="INCI_SMTP_HOST")
    smtp_port: int = Field(587, ge=1, le=65535, validation_alias="INCI_SMTP_PORT")
    smtp_user: str = Field("", validation_alias="INCI_SMTP_USER")
    smtp_password: SecretStr = Field(SecretStr(""), validation_alias="INCI_SMTP_PASSWORD")
    smtp_from: str = Field("", validation_alias="INCI_SMTP_FROM")
    smtp_to: str = Field("", validation_alias="INCI_SMTP_TO")
    smtp_tls: Literal["starttls", "ssl", "none"] = Field(
        "starttls", validation_alias="INCI_SMTP_TLS"
    )
    digest_hours: float = Field(0, ge=0, allow_inf_nan=False, validation_alias="INCI_DIGEST_HOURS")

    log_files: str = Field("", validation_alias="INCI_LOG_FILES")
    journal_units: str = Field("", validation_alias="INCI_JOURNAL_UNITS")
    source_dir: Path | None = Field(None, validation_alias="INCI_SOURCE_DIR")
    rules_dir: Path | None = Field(None, validation_alias="INCI_RULES_DIR")
    services: str = Field("", validation_alias="INCI_SERVICES")

    github_repo: str = Field(
        "", pattern=r"^([\w.-]+/[\w.-]+)?$", validation_alias="INCI_GITHUB_REPO"
    )
    github_folder: str = Field("", validation_alias="INCI_GITHUB_FOLDER")
    github_token: SecretStr = Field(SecretStr(""), validation_alias="INCI_GITHUB_TOKEN")

    auto_pr: bool = Field(True, validation_alias="INCI_AUTO_PR")
    max_prs_per_day: int = Field(5, ge=0, validation_alias="INCI_MAX_PRS_PER_DAY")

    docker_url: str = Field("http://127.0.0.1:9375", validation_alias="INCI_DOCKER_URL")
    docker_containers: str = Field("", validation_alias="INCI_DOCKER_CONTAINERS")
    k8s_pods: str = Field("", validation_alias="INCI_K8S_PODS")
    k8s_api_url: str = Field("", validation_alias="INCI_K8S_API_URL")
    k8s_token_file: str = Field("", validation_alias="INCI_K8S_TOKEN_FILE")
    k8s_ca_file: str = Field("", validation_alias="INCI_K8S_CA_FILE")

    reading: Literal["rules", "agent", "both"] = Field("rules", validation_alias="INCI_READING")
    scan_minutes: float = Field(15, gt=0, validation_alias="INCI_SCAN_MINUTES")
    max_scans_per_day: int = Field(100, ge=0, validation_alias="INCI_MAX_SCANS_PER_DAY")
    scan_model_override: str = Field("", validation_alias="INCI_SCAN_MODEL")

    max_investigations_per_day: int = Field(
        20, ge=0, validation_alias="INCI_MAX_INVESTIGATIONS_PER_DAY"
    )
    # US dollars, estimated from the price list. 0 means no limit.
    max_cost_per_day: float = Field(
        0.0, ge=0, allow_inf_nan=False, validation_alias="INCI_MAX_COST_PER_DAY"
    )
    max_steps: int = Field(12, ge=2, le=50, validation_alias="INCI_MAX_STEPS")
    quiet_minutes: int = Field(60, ge=1, validation_alias="INCI_QUIET_MINUTES")
    storm_seconds: float = Field(60, ge=0, validation_alias="INCI_STORM_SECONDS")
    storm_threshold: int = Field(5, ge=1, validation_alias="INCI_STORM_THRESHOLD")

    db_path: Path = Field(Path("inci.db"), validation_alias="INCI_DB_PATH")
    poll_seconds: float = Field(2, gt=0, validation_alias="INCI_POLL_SECONDS")
    heartbeat_url: SecretStr = Field(SecretStr(""), validation_alias="INCI_HEARTBEAT_URL")

    @field_validator("log_files")
    @classmethod
    def _absolute_logs(cls, value: str) -> str:
        for pattern in _split(value):
            if not Path(pattern).is_absolute():
                raise ValueError(f"log path must be absolute: {pattern}")
        return value

    @field_validator("journal_units")
    @classmethod
    def _plain_units(cls, value: str) -> str:
        for unit in _split(value):
            if not _UNIT.fullmatch(unit):
                raise ValueError("write unit names such as shop.service, without * or spaces")
        return value

    @field_validator("docker_url")
    @classmethod
    def _no_socket(cls, value: str) -> str:
        if not value.startswith(("http://", "https://")):
            raise ValueError("use the read-only filter in deploy/docker, not the Docker socket")
        return value

    @field_validator("k8s_pods")
    @classmethod
    def _namespaced(cls, value: str) -> str:
        for pattern in _split(value):
            namespace, _, pod = pattern.partition("/")
            if not namespace or not pod or "*" in namespace:
                raise ValueError("write each entry as namespace/pod, e.g. shop/*")
        return value

    @field_validator("k8s_api_url")
    @classmethod
    def _k8s_https(cls, value: str) -> str:
        if value and not value.startswith("https://"):
            raise ValueError("must be an https:// URL")
        return value

    @model_validator(mode="after")
    def _k8s_complete(self) -> "Settings":
        if self.k8s_pods and not (self.k8s_api_url and self.k8s_token_file):
            raise ValueError("INCI_K8S_PODS also needs INCI_K8S_API_URL and INCI_K8S_TOKEN_FILE")
        return self

    @field_validator("telegram_bot_token")
    @classmethod
    def _telegram_token(cls, value: SecretStr) -> SecretStr:
        # It becomes part of a URL, so it must not be able to change where that leads.
        if not re.fullmatch(r"(\d+:[\w-]+)?", value.get_secret_value(), re.ASCII):
            raise ValueError("does not look like a bot token from @BotFather")
        return value

    @field_validator("webhook_url")
    @classmethod
    def _https_or_local(cls, value: SecretStr) -> SecretStr:
        text = value.get_secret_value()
        # urlsplit can fail, and its message would repeat a part of the URL.
        try:
            url = urlsplit(text)
            allowed = url.scheme == "https" or url.scheme == "http" and url.hostname in _LOOPBACK
            allowed = allowed and bool(url.hostname)
        except ValueError:
            allowed = False
        if text and not allowed:
            raise ValueError("must be an https:// URL, or http:// on 127.0.0.1 or localhost")
        return value

    @field_validator("smtp_from", "smtp_to")
    @classmethod
    def _addresses(cls, value: str) -> str:
        if any("@" not in item for item in _split(value)) or re.search(r"[\r\n]", value):
            raise ValueError("must be an email address")
        return value

    @model_validator(mode="after")
    def _channels_complete(self) -> "Settings":
        if bool(self.telegram_bot_token.get_secret_value()) != bool(self.telegram_chat_id):
            raise ValueError("Telegram needs both TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID")
        if not self.smtp_host:
            return self
        if not (self.smtp_from and self.smtp_recipients):
            raise ValueError("INCI_SMTP_HOST also needs INCI_SMTP_FROM and INCI_SMTP_TO")
        if bool(self.smtp_user) != bool(self.smtp_password.get_secret_value()):
            raise ValueError("set both INCI_SMTP_USER and INCI_SMTP_PASSWORD, or neither")
        if self.smtp_user and self.smtp_tls == "none" and self.smtp_host not in _LOOPBACK:
            raise ValueError("INCI_SMTP_TLS=none would send INCI_SMTP_PASSWORD unencrypted")
        return self

    @field_validator("discord_webhook_url", "slack_webhook_url", "heartbeat_url")
    @classmethod
    def _https_only(cls, value: SecretStr) -> SecretStr:
        if value.get_secret_value() and not value.get_secret_value().startswith("https://"):
            raise ValueError("must be an https:// URL")
        return value

    @property
    def model(self) -> str:
        return self.model_override or DEFAULT_MODELS[self.provider]

    @property
    def can_draft(self) -> bool:
        return bool(self.github_repo and self.source_dir and self.github_token.get_secret_value())

    @property
    def backup_model(self) -> str:
        """Empty if switched off."""
        chosen = self.backup_model_override or BACKUP_MODELS[self.provider]
        return "" if chosen.lower() == "off" else chosen

    @property
    def scan_model(self) -> str:
        return self.scan_model_override or self.model

    @property
    def api_key(self) -> str:
        key = self.anthropic_api_key if self.provider == "claude" else self.gemini_api_key
        return key.get_secret_value()

    @property
    def log_patterns(self) -> list[str]:
        return _split(self.log_files)

    @property
    def journal_unit_names(self) -> list[str]:
        return list(dict.fromkeys(_split(self.journal_units)))

    @property
    def smtp_recipients(self) -> list[str]:
        return _split(self.smtp_to)

    @property
    def docker_patterns(self) -> list[str]:
        return _split(self.docker_containers)

    @property
    def k8s_patterns(self) -> list[str]:
        return _split(self.k8s_pods)

    @property
    def service_names(self) -> list[str]:
        return _split(self.services)

    @property
    def secrets(self) -> list[str]:
        """Inci's own credentials, so they can be scrubbed from anything it sends."""
        fields = (
            self.anthropic_api_key,
            self.gemini_api_key,
            self.discord_webhook_url,
            self.discord_bot_token,
            self.slack_webhook_url,
            self.telegram_bot_token,
            self.pagerduty_routing_key,
            self.webhook_url,
            self.webhook_secret,
            self.smtp_password,
            self.github_token,
            self.heartbeat_url,
        )
        return [s.get_secret_value() for s in fields if s.get_secret_value()]
