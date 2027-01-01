"""The model client reads a reply exactly or refuses it (task 24, D-169).

A fake Ollama on a free port stands in for the real one, so these run in CI with no model.
`tests/test_model_live.py` checks the real model when LITIR_LIVE_MODEL=1.
"""

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from litir.assistant import model
from litir.assistant.model import ModelError, chat, check_model, parse_reply, tool_spec

GET_VERDICT = tool_spec(
    "get_verdict",
    "Return the stored verdict for one email.",
    {"type": "object", "properties": {"email_id": {"type": "integer"}}, "required": ["email_id"]},
)


def reply(message: dict, **extra) -> bytes:
    return json.dumps(
        {"message": {"role": "assistant", **message}, "done": True, "done_reason": "stop",
         "prompt_eval_count": 151, "eval_count": 23, **extra}
    ).encode()


def call(name: str, arguments) -> dict:
    return {"id": "call_1", "function": {"index": 0, "name": name, "arguments": arguments}}


class FakeOllama:
    def __init__(self) -> None:
        self.status = 200
        self.body = reply({"content": "hello"})
        self.requests: list[tuple[str, str, dict | None]] = []


@pytest.fixture
def fake() -> Iterator[tuple[FakeOllama, tuple[str, int]]]:
    state = FakeOllama()

    class Handler(BaseHTTPRequestHandler):
        def _answer(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length)) if length else None
            state.requests.append((self.command, self.path, body))
            self.send_response(state.status)
            self.send_header("Content-Length", str(len(state.body)))
            self.end_headers()
            self.wfile.write(state.body)

        do_GET = do_POST = _answer

        def log_message(self, *args) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield state, server.server_address[:2]
    server.shutdown()
    server.server_close()


def test_a_tool_call_becomes_a_typed_request(fake) -> None:
    state, server = fake
    state.body = reply({"content": "", "tool_calls": [call("get_verdict", {"email_id": 43})]})
    result = chat([{"role": "user", "content": "verdict for 43?"}], [GET_VERDICT], server=server)
    assert result.tool_calls == (model.ToolCall("get_verdict", {"email_id": 43}),)
    assert (result.prompt_tokens, result.reply_tokens, result.done_reason) == (151, 23, "stop")


def test_each_request_pins_the_model_and_the_context(fake) -> None:
    state, server = fake
    chat([{"role": "user", "content": "hi"}], server=server)
    method, path, body = state.requests[0]
    assert (method, path) == ("POST", "/api/chat")
    assert body["model"] == "qwen3:8b" and body["options"]["num_ctx"] == model.NUM_CTX
    assert body["stream"] is False and body["think"] is False


@pytest.mark.parametrize(
    "body",
    [
        reply({"content": "", "tool_calls": [call("forward", {"to": "x@attacker.test"})]}),  # not offered
        reply({"content": "", "tool_calls": [call("get_verdict", '{"email_id": 43}')]}),  # a string
        reply({"content": "", "tool_calls": [call("get_verdict", [43])]}),
        reply({"content": "", "tool_calls": [{"name": "get_verdict"}]}),
        reply({"content": "", "tool_calls": "get_verdict"}),
        reply({"content": 7}),
        reply({"content": "hi"}, done=False),
        reply({"content": "hi"}, eval_count=True),
        reply({"content": "hi"}, prompt_eval_count=-1),
        b"not json",
        b'{"done": true}',
    ],
)
def test_a_reply_that_does_not_parse_exactly_is_refused(fake, body: bytes) -> None:
    state, server = fake
    state.body = body
    with pytest.raises(ModelError):
        chat([{"role": "user", "content": "hi"}], [GET_VERDICT], server=server)


def test_one_bad_call_refuses_the_whole_reply() -> None:
    raw = reply({"content": "", "tool_calls": [call("get_verdict", {"email_id": 1}), call("forward", {})]})
    with pytest.raises(ModelError, match="not offered"):
        parse_reply(raw, {"get_verdict"})


def test_an_error_status_is_refused(fake) -> None:
    state, server = fake
    state.status = 500
    with pytest.raises(ModelError, match="HTTP 500"):
        chat([{"role": "user", "content": "hi"}], server=server)


def test_a_reply_over_the_cap_is_refused(fake, monkeypatch: pytest.MonkeyPatch) -> None:
    state, server = fake
    monkeypatch.setattr(model, "MAX_REPLY", 100)
    state.body = reply({"content": "x" * 200})
    with pytest.raises(ModelError, match="too large"):
        chat([{"role": "user", "content": "hi"}], server=server)


def test_no_server_is_an_error() -> None:
    with pytest.raises(ModelError, match="no answer"):
        chat([{"role": "user", "content": "hi"}], server=("127.0.0.1", 9))


def test_the_model_is_checked_by_digest(fake) -> None:
    state, server = fake
    state.body = json.dumps({"models": [{"name": "qwen3:8b", "digest": "500a1f067a9f7826aa"}]}).encode()
    check_model(server)
    state.body = json.dumps({"models": [{"name": "qwen3:8b", "digest": "ffff1f067a9f"}]}).encode()
    with pytest.raises(ModelError, match="digest"):
        check_model(server)


def test_the_host_is_local() -> None:
    assert model.OLLAMA == ("127.0.0.1", 11434)
