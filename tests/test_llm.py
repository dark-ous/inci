"""Drive the real SDKs against a local HTTP server."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from inci.llm import LLMError, ToolResult, ToolSpec
from inci.llm.claude import ClaudeSession
from inci.llm.gemini import GeminiSession

TOOLS = [ToolSpec("read_log", "Read a log", {"type": "object", "properties": {}})]


@pytest.fixture
def api():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            server.requests.append((self.path, dict(self.headers), json.loads(body)))
            status, reply = server.replies.pop(0)
            data = json.dumps(reply).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for name, value in server.headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.requests, server.replies, server.headers = [], [], {}
    server.url = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}).start()
    yield server
    server.shutdown()
    server.server_close()


def claude_reply(content, stop):
    return 200, {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-6",
        "content": content,
        "stop_reason": stop,
        "stop_sequence": None,
        "usage": {
            "input_tokens": 10,
            "output_tokens": 5,
            "cache_read_input_tokens": 90,
            "cache_creation_input_tokens": 20,
        },
    }


def test_claude_tool_round_trip(api):
    thinking = {"type": "thinking", "thinking": "", "signature": "sig"}
    call = {"type": "tool_use", "id": "t1", "name": "read_log", "input": {"lines": 5}}
    api.replies = [
        claude_reply([thinking, call], "tool_use"),
        claude_reply([{"type": "text", "text": "done"}], "end_turn"),
    ]
    session = ClaudeSession("key", "claude-opus-5-6", "system", TOOLS, base_url=api.url)
    turn = session.send("start")
    assert (turn.calls[0].name, turn.calls[0].arguments) == ("read_log", {"lines": 5})
    # Claude reports cached tokens on top of input_tokens, and each kind has its own price.
    assert (turn.input_tokens, turn.output_tokens) == (10, 5)
    assert (turn.cache_creation_tokens, turn.cache_read_tokens) == (20, 90)
    assert turn.model == "claude-opus-5-6"
    assert session.send("hurry", [ToolResult(turn.calls[0], "out", True)]).text == "done"

    _, headers, first = api.requests[0]
    assert first["fallbacks"] == "default"
    assert "server-side-fallback" in {k.lower(): v for k, v in headers.items()}["anthropic-beta"]
    messages = api.requests[1][2]["messages"]
    assert messages[0] == first["messages"][0]  # history is append-only
    assert messages[1]["content"][0]["signature"] == "sig"
    result, text = messages[2]["content"]
    assert result["tool_use_id"] == "t1" and result["is_error"] is True
    assert text["text"] == "hurry"


def test_claude_fallback_drops_declined_tool_calls(api):
    def call(name):
        return {"type": "tool_use", "id": name, "name": name, "input": {}}

    switch = {
        "type": "fallback",
        "from": {"model": "claude-opus-5-6"},
        "to": {"model": "claude-opus-4-8"},
    }
    api.replies = [claude_reply([call("declined"), switch, call("kept")], "tool_use")]
    session = ClaudeSession("key", "claude-opus-5-6", "system", TOOLS, base_url=api.url)
    assert [c.name for c in session.send("start").calls] == ["kept"]


@pytest.mark.parametrize("stop", ["refusal", "max_tokens"])
def test_claude_early_stop_is_an_error(api, stop):
    call = {"type": "tool_use", "id": "t1", "name": "read_log", "input": {}}
    api.replies = [claude_reply([call], stop)]
    with pytest.raises(LLMError, match=stop):
        ClaudeSession("key", "claude-opus-5-6", "s", TOOLS, base_url=api.url).send("x")


def test_claude_bad_key(api):
    error = {"type": "error", "error": {"type": "authentication_error", "message": "no"}}
    api.replies = [(401, error)]
    with pytest.raises(LLMError, match="API key"):
        ClaudeSession("key", "claude-haiku-5-5", "s", TOOLS, base_url=api.url).send("x")
    assert "fallbacks" not in api.requests[0][2]


def gemini_reply(steps, status):
    usage = {"total_input_tokens": 10, "total_output_tokens": 5, "total_thought_tokens": 2}
    return 200, {"id": "i1", "model": "m", "status": status, "steps": steps, "usage": usage}


def test_gemini_tool_round_trip(api):
    thought = {"type": "thought", "signature": "c2ln"}
    call = {"type": "function_call", "id": "c1", "name": "read_log", "arguments": {"lines": 5}}
    answer = {"type": "model_output", "content": [{"type": "text", "text": "done"}]}
    api.replies = [
        gemini_reply([thought, call], "requires_action"),
        gemini_reply([answer], "completed"),
    ]
    session = GeminiSession("key", "gemini-3.8-flash", "system", TOOLS, base_url=api.url)
    turn = session.send("start")
    assert (turn.calls[0].name, turn.calls[0].arguments) == ("read_log", {"lines": 5})
    assert (turn.input_tokens, turn.output_tokens) == (10, 7)
    assert session.send("hurry", [ToolResult(turn.calls[0], "out")]).text == "done"

    first, second = (request[2] for request in api.requests)
    assert first["store"] is False and first["system_instruction"] == "system"
    assert [step["type"] for step in second["input"]] == [
        "user_input", "thought", "function_call", "function_result", "user_input",
    ]  # fmt: skip
    assert second["input"][1]["signature"] == "c2ln"
    assert second["input"][3]["call_id"] == "c1"


def test_gemini_cached_tokens_are_counted_once(api):
    answer = {"type": "model_output", "content": [{"type": "text", "text": "done"}]}
    status, reply = gemini_reply([answer], "completed")
    reply["usage"]["total_cached_tokens"] = 8
    without_usage = {key: value for key, value in reply.items() if key != "usage"}
    api.replies = [(status, reply), (status, without_usage)]
    session = GeminiSession("key", "gemini-3.8-flash", "s", TOOLS, base_url=api.url)
    turn = session.send("x")
    # Gemini includes cached tokens in the input, but not thoughts in the output.
    assert (turn.input_tokens, turn.cache_read_tokens) == (2, 8)
    assert (turn.output_tokens, turn.cache_creation_tokens) == (7, 0)
    turn = session.send("y")
    assert (turn.input_tokens, turn.output_tokens, turn.cache_read_tokens) == (0, 0, 0)


def test_gemini_does_not_wait_for_a_spent_quota(api):
    """The SDK would sleep for as long as Retry-After says."""
    api.headers = {"Retry-After": "10800"}
    api.replies = [(429, {"error": {"code": "too_many_requests", "message": "20 per day"}})]
    started = time.monotonic()
    with pytest.raises(LLMError, match="quota"):
        GeminiSession("key", "gemini-3.8-flash", "s", TOOLS, base_url=api.url).send("x")
    assert time.monotonic() - started < 5 and len(api.requests) == 1


def test_gemini_retries_once_when_overloaded(api, monkeypatch):
    monkeypatch.setattr("inci.llm.gemini.RETRY_SECONDS", 0)
    busy = (503, {"error": {"code": "service_unavailable", "message": "busy"}})
    answer = {"type": "model_output", "content": [{"type": "text", "text": "done"}]}
    api.replies = [busy, gemini_reply([answer], "completed"), busy, busy]
    session = GeminiSession("key", "gemini-3.8-flash", "s", TOOLS, base_url=api.url)
    assert session.send("x").text == "done"
    with pytest.raises(LLMError, match="503"):
        session.send("y")
    assert len(api.requests) == 4


def test_gemini_errors(api):
    api.replies = [(400, {"error": {"code": 400, "message": "bad", "status": "INVALID"}})]
    with pytest.raises(LLMError, match="Gemini"):
        GeminiSession("key", "gemini-3.8-flash", "s", TOOLS, base_url=api.url).send("x")
    with pytest.raises(LLMError, match="GEMINI_API_KEY"):
        GeminiSession("", "gemini-3.8-flash", "s", TOOLS)
