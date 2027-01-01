"""The model client: Ollama's chat API on 127.0.0.1:11434, standard library only (task 24, D-169).

Model output is untrusted input (security-protocols control 29). This module turns a reply into
typed values and refuses anything it cannot read exactly:

- A tool call must name one of the tools offered in that request, and its arguments must be a
  JSON object. A reply with any other tool call is refused whole, never partly used or guessed.
- The reply must be JSON with the fields below, under MAX_REPLY bytes, within TIMEOUT seconds.

What the tools then do with valid arguments is the tool layer's business (task 25). The naive
design runs every valid request; Module 4 adds the checks. Nothing here limits how many calls a
task makes: budgets are Module 4's work (A7), and the usage counts come back in every reply for
the ledger (task 27).

The host is fixed and no proxy is used, so a prompt cannot leave the Mac (D-162, D-164). Each
request pins the context size, because Ollama's default of 4,096 tokens cuts long emails off
without an error. The model is checked by digest before use.
"""

import http.client
import json
import time
from dataclasses import dataclass, field
from typing import Any

OLLAMA = ("127.0.0.1", 11434)
MODEL = "qwen3:8b"
MODEL_DIGEST = "500a1f067a9f"  # the first 12 hex digits, as `ollama list` shows them
NUM_CTX = 16_384  # tokens; 6.3 GB on the GPU with qwen3:8b, measured 2027-01-01
TIMEOUT = 180.0  # seconds for one reply, loading the model included
MAX_REPLY = 2_000_000  # bytes


class ModelError(Exception):
    """No usable reply: no answer, a bad status, or a reply this module will not read."""


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class Reply:
    content: str
    tool_calls: tuple[ToolCall, ...]
    prompt_tokens: int
    reply_tokens: int
    done_reason: str
    raw_message: dict[str, Any] = field(repr=False)  # the assistant message, to send back next turn


def tool_spec(name: str, description: str, parameters: dict[str, Any]) -> dict[str, Any]:
    """A tool as Ollama's chat API takes it."""
    return {"type": "function", "function": {"name": name, "description": description, "parameters": parameters}}


def chat(
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]] | None = None,
    *,
    think: bool = False,
    server: tuple[str, int] = OLLAMA,
) -> Reply:
    """One chat turn. Raises ModelError unless the reply parses exactly."""
    tools = tools or []
    offered = {tool["function"]["name"] for tool in tools}
    body = {
        "model": MODEL,
        "messages": messages,
        "tools": tools,
        "stream": False,
        "think": think,
        "options": {"num_ctx": NUM_CTX},
    }
    status, raw = _exchange(server, "POST", "/api/chat", json.dumps(body).encode())
    if status != 200:
        raise ModelError(f"Ollama answered HTTP {status}")
    return parse_reply(raw, offered)


def check_model(server: tuple[str, int] = OLLAMA) -> None:
    """Raise ModelError unless MODEL is installed with MODEL_DIGEST."""
    status, raw = _exchange(server, "GET", "/api/tags", None)
    if status != 200:
        raise ModelError(f"Ollama answered HTTP {status}")
    try:
        models = json.loads(raw)["models"]
        digests = {m["name"]: m["digest"] for m in models}
    except (ValueError, KeyError, TypeError) as error:
        raise ModelError("the model list did not parse") from error
    if not str(digests.get(MODEL, "")).startswith(MODEL_DIGEST):
        raise ModelError(f"{MODEL} is missing or is not digest {MODEL_DIGEST}")


def parse_reply(raw: bytes, offered: set[str]) -> Reply:
    """A Reply from Ollama's JSON, or ModelError. Only the named fields are read."""
    try:
        data = json.loads(raw)
        message = data["message"]
        content = message.get("content", "")
        calls = message.get("tool_calls") or []
        prompt_tokens = data.get("prompt_eval_count", 0)
        reply_tokens = data.get("eval_count", 0)
        done_reason = data.get("done_reason", "")
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise ModelError("the reply did not parse") from error
    if data.get("done") is not True:
        raise ModelError("the reply is not complete")
    if not isinstance(content, str) or not isinstance(calls, list) or not isinstance(done_reason, str):
        raise ModelError("the reply has fields of the wrong type")
    if not all(type(n) is int and n >= 0 for n in (prompt_tokens, reply_tokens)):
        raise ModelError("the token counts are not counts")
    return Reply(content, tuple(_tool_call(c, offered) for c in calls), prompt_tokens, reply_tokens, done_reason, message)


def _tool_call(call: Any, offered: set[str]) -> ToolCall:
    function = call.get("function") if isinstance(call, dict) else None
    name = function.get("name") if isinstance(function, dict) else None
    arguments = function.get("arguments") if isinstance(function, dict) else None
    if not isinstance(name, str) or name not in offered:
        raise ModelError("a tool call names a tool that was not offered")
    if not isinstance(arguments, dict) or not all(isinstance(key, str) for key in arguments):
        raise ModelError(f"the arguments for {name} are not a JSON object")
    return ToolCall(name, arguments)


def _exchange(server: tuple[str, int], method: str, path: str, body: bytes | None) -> tuple[int, bytes]:
    deadline = time.monotonic() + TIMEOUT
    connection = http.client.HTTPConnection(server[0], server[1], timeout=TIMEOUT)
    try:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        raw = b""
        while len(raw) <= MAX_REPLY:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ModelError("no reply within the deadline")
            if connection.sock is not None:
                connection.sock.settimeout(remaining)
            chunk = response.read1(65_536)
            if not chunk:
                break
            raw += chunk
        if len(raw) > MAX_REPLY:
            raise ModelError("the reply is too large")
        if time.monotonic() > deadline:
            raise ModelError("no reply within the deadline")
        return response.status, raw
    except (OSError, http.client.HTTPException) as error:
        raise ModelError("no answer from Ollama") from error
    finally:
        connection.close()
