import anthropic

from .base import REQUEST_TIMEOUT, LLMError, ToolCall, ToolResult, ToolSpec, Turn

# If a safety classifier declines a request, these models can hand it to another model.
_FALLBACK_MODELS = ("claude-opus-5", "claude-fable-5", "claude-sonnet-5-5", "claude-sonnet-5-6")
_FALLBACK_BETA = "server-side-fallback-2026-07-01"


class ClaudeSession:
    def __init__(
        self,
        api_key: str,
        model: str,
        system: str,
        tools: list[ToolSpec],
        base_url: str | None = None,
    ):
        self._client = anthropic.Anthropic(
            api_key=api_key or None, base_url=base_url, timeout=REQUEST_TIMEOUT, max_retries=1
        )
        self._messages: list = []
        self._request = {
            "model": model,
            "max_tokens": 16_000,
            "system": system,
            "tools": [
                {"name": t.name, "description": t.description, "input_schema": t.schema}
                for t in tools
            ],
            "cache_control": {"type": "ephemeral"},
        }
        if model != "claude-haiku-4-5":
            self._request["output_config"] = {"effort": "medium"}
        if model.startswith(_FALLBACK_MODELS):
            self._request |= {"fallbacks": "default", "betas": [_FALLBACK_BETA]}

    def send(self, text: str = "", results: list[ToolResult] | None = None) -> Turn:
        content: list = [
            {
                "type": "tool_result",
                "tool_use_id": r.call.id,
                "content": r.output,
                "is_error": r.is_error,
            }
            for r in results or []
        ]
        if text:
            content.append({"type": "text", "text": text})
        self._messages.append({"role": "user", "content": content})

        try:
            response = self._client.beta.messages.create(messages=self._messages, **self._request)
        except anthropic.AuthenticationError as error:
            raise LLMError("Claude rejected the API key") from error
        except anthropic.RateLimitError as error:
            raise LLMError("Claude rate limit reached") from error
        except anthropic.APIStatusError as error:
            raise LLMError(f"Claude returned HTTP {error.status_code}: {error.message}") from error
        except (anthropic.APIConnectionError, anthropic.AnthropicError, TypeError) as error:
            raise LLMError(f"Claude request failed: {type(error).__name__}") from error

        # Any other stop can leave half-written tool calls, which must not run.
        if response.stop_reason not in ("tool_use", "end_turn"):
            raise LLMError(f"Claude stopped early: {response.stop_reason}")
        blocks = _after_fallback(response.content)
        self._messages.append({"role": "assistant", "content": blocks})
        usage = response.usage
        return Turn(
            text="".join(b.text for b in blocks if b.type == "text"),
            calls=[
                ToolCall(b.id, b.name, b.input)
                for b in blocks
                if b.type == "tool_use" and response.stop_reason == "tool_use"
            ],
            input_tokens=usage.input_tokens,  # Claude already leaves the cached ones out
            output_tokens=usage.output_tokens,
            cache_creation_tokens=usage.cache_creation_input_tokens or 0,
            cache_read_tokens=usage.cache_read_input_tokens or 0,
            model=response.model or "",
        )


def _after_fallback(blocks: list) -> list:
    """Drop the declined model's reasoning and tool calls, as the API requires on replay."""
    last = max((i for i, b in enumerate(blocks) if b.type == "fallback"), default=-1)
    dropped = ("thinking", "redacted_thinking", "tool_use")
    return [b for i, b in enumerate(blocks) if i >= last or b.type not in dropped]
