from dataclasses import dataclass, field
from typing import Protocol

from pydantic import BaseModel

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
    input_tokens: int = 0  # not counting the two kinds of cached tokens below
    output_tokens: int = 0  # thinking included
    cache_creation_tokens: int = 0
    cache_read_tokens: int = 0
    model: str = ""  # the one that answered, which may not be the one that was asked


def clean_schema(model: type[BaseModel]) -> dict:
    """JSON Schema limited to the keywords both providers accept."""
    root = model.model_json_schema()
    definitions = root.pop("$defs", {})

    def clean(node):
        if isinstance(node, list):
            return [clean(item) for item in node]
        if not isinstance(node, dict):
            return node
        if "$ref" in node:
            return clean(definitions[node["$ref"].rsplit("/", 1)[-1]])
        out = {}
        for key, value in node.items():
            if key == "properties":
                out[key] = {name: clean(child) for name, child in value.items()}
            elif key in ("type", "description", "enum", "items", "required"):
                out[key] = clean(value)
        return out

    return {"properties": {}, **clean(root)}


class Session(Protocol):
    """One conversation. The session keeps its history in the provider's own format."""

    def send(self, text: str = "", results: list[ToolResult] | None = None) -> Turn: ...
