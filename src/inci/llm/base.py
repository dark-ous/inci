from dataclasses import dataclass, field
from typing import Protocol

REQUEST_TIMEOUT = 90.0  # seconds; one slow answer must not hold up other alerts


class LLMError(Exception):
    """The provider failed or stopped without a usable answer."""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    schema: dict


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict


@dataclass(frozen=True)
class ToolResult:
    call: ToolCall
    output: str
    is_error: bool = False


@dataclass(frozen=True)
class Turn:
    text: str
    calls: list[ToolCall] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0


class Session(Protocol):
    """One conversation. The session keeps its history in the provider's own format."""

    def send(self, text: str = "", results: list[ToolResult] | None = None) -> Turn: ...
