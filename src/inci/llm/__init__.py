"""One small interface over the supported LLM providers."""

from ..config import Settings
from .base import LLMError, Session, ToolCall, ToolResult, ToolSpec, Turn, clean_schema
from .cost import estimate_cost

__all__ = [
    "LLMError",
    "Session",
    "ToolCall",
    "ToolResult",
    "ToolSpec",
    "Turn",
    "clean_schema",
    "estimate_cost",
    "start_session",
]


def start_session(
    settings: Settings, system: str, tools: list[ToolSpec], model: str = ""
) -> Session:
    model = model or settings.model
    # Imported here so that only the chosen provider's SDK is loaded.
    if settings.provider == "gemini":
        from .gemini import GeminiSession

        return GeminiSession(settings.api_key, model, system, tools)
    from .claude import ClaudeSession

    return ClaudeSession(settings.api_key, model, system, tools)
