"""Settings, read from the environment or a .env file."""

from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_MODELS = {"claude": "claude-opus-5-6", "gemini": "gemini-3.8-flash"}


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
    discord_webhook_url: SecretStr = Field(SecretStr(""), validation_alias="DISCORD_WEBHOOK_URL")

    log_files: str = Field("", validation_alias="INCI_LOG_FILES")
    source_dir: Path | None = Field(None, validation_alias="INCI_SOURCE_DIR")
    services: str = Field("", validation_alias="INCI_SERVICES")

    reading: Literal["rules", "agent", "both"] = Field("rules", validation_alias="INCI_READING")
    scan_minutes: float = Field(15, gt=0, validation_alias="INCI_SCAN_MINUTES")
    max_scans_per_day: int = Field(100, ge=0, validation_alias="INCI_MAX_SCANS_PER_DAY")
    scan_model_override: str = Field("", validation_alias="INCI_SCAN_MODEL")

    max_investigations_per_day: int = Field(
        20, ge=0, validation_alias="INCI_MAX_INVESTIGATIONS_PER_DAY"
    )
    max_steps: int = Field(12, ge=2, le=50, validation_alias="INCI_MAX_STEPS")
    quiet_minutes: int = Field(60, ge=1, validation_alias="INCI_QUIET_MINUTES")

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

    @field_validator("discord_webhook_url", "heartbeat_url")
    @classmethod
    def _https_only(cls, value: SecretStr) -> SecretStr:
        if value.get_secret_value() and not value.get_secret_value().startswith("https://"):
            raise ValueError("must be an https:// URL")
        return value

    @property
    def model(self) -> str:
        return self.model_override or DEFAULT_MODELS[self.provider]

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
    def service_names(self) -> list[str]:
        return _split(self.services)

    @property
    def secrets(self) -> list[str]:
        """Inci's own credentials, so they can be scrubbed from anything it sends."""
        fields = (
            self.anthropic_api_key,
            self.gemini_api_key,
            self.discord_webhook_url,
            self.heartbeat_url,
        )
        return [s.get_secret_value() for s in fields if s.get_secret_value()]
