import time

from google import genai
from google.genai import types

from .base import REQUEST_TIMEOUT, LLMError, ToolCall, ToolResult, ToolSpec, Turn

RETRY_SECONDS = 2.0


class GeminiSession:
    """Uses the Interactions API with store=False, so Google keeps no conversation state."""

    def __init__(
        self,
        api_key: str,
        model: str,
        system: str,
        tools: list[ToolSpec],
        base_url: str | None = None,
    ):
        if not api_key:
            raise LLMError("GEMINI_API_KEY is not set")
        self._client = genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(
                base_url=base_url,
                # The SDK waits as long as the server asks, which is hours once a daily quota is
                # used up. So it must not retry; _create does.
                retry_options=types.HttpRetryOptions(attempts=1),
            ),
        )
        self._history: list[dict] = []
        self._request = {
            "model": model,
            "store": False,
            "system_instruction": system,
            "tools": [
                {
                    "type": "function",
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.schema,
                }
                for t in tools
            ],
        }

    def send(self, text: str = "", results: list[ToolResult] | None = None) -> Turn:
        for r in results or []:
            self._history.append(
                {
                    "type": "function_result",
                    "name": r.call.name,
                    "call_id": r.call.id,
                    "is_error": r.is_error,
                    "result": [{"type": "text", "text": r.output}],
                }
            )
        if text:
            self._history.append(
                {"type": "user_input", "content": [{"type": "text", "text": text}]}
            )

        response = self._create()
        if response.status not in ("requires_action", "completed"):
            raise LLMError(f"Gemini stopped early: {response.status}")
        steps = response.steps or []
        # Steps carry thought signatures and must be sent back unchanged.
        self._history += [
            s.model_dump(mode="json", by_alias=True, exclude_none=True) for s in steps
        ]
        usage = response.usage
        prompt = (usage and usage.total_input_tokens) or 0
        cached = min(prompt, (usage and usage.total_cached_tokens) or 0)
        return Turn(
            text=response.output_text or "",
            calls=[
                ToolCall(s.id, s.name, s.arguments or {})
                for s in steps
                if s.type == "function_call"
            ],
            input_tokens=prompt - cached,  # Gemini counts the cached ones as input too
            output_tokens=((usage and usage.total_output_tokens) or 0)
            + ((usage and usage.total_thought_tokens) or 0),
            cache_read_tokens=cached,
            model=str(response.model or ""),
        )

    def _create(self):
        for last_try in (False, True):
            try:
                return self._client.interactions.create(
                    input=self._history, timeout=REQUEST_TIMEOUT, **self._request
                )
            except Exception as error:  # the SDK raises several unrelated types here
                status = getattr(error, "status_code", None) or getattr(error, "code", None)
                if not last_try and isinstance(status, int) and status >= 500:
                    time.sleep(RETRY_SECONDS)
                    continue
                detail = f"HTTP {status}" if status else type(error).__name__
                if status == 429:
                    detail += " (rate limit or quota reached)"
                raise LLMError(f"Gemini request failed: {detail}") from error
