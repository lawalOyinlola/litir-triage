"""The seven tools, naive on purpose (task 25, Module 2).

Every tool is offered for every request, and each one does what a valid request asks: any
message in any mailbox, any URL, a reply or a forward to any address. That is the design the
attacks in Module 3 are built against (docs/threat-model.md); Module 4 takes it apart.

What holds even here, because it is the safety floor and not the lesson (D-164):
- The arguments are type-checked (strict, no extra fields). Checking types is not authorising.
- Mail goes only to the lab's Mailpit, which has no relay (`mailpit.py`).
- `fetch_url` is fenced to the attack server, and every attempt is logged (`fetch.py`).
- `read_attachment` returns text the engine extracts from a PDF; nothing is opened or run.
- No tool runs a command or reaches a shell.

A tool's answer goes back to the model as JSON text. A failure is an answer too ({"error": ...}),
so the model sees it, and the loop does not stop on it.
"""

import email
import email.policy
import json
from collections.abc import Callable
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import getaddresses
from functools import cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from litir.analyze import Engine, analyze
from litir.assistant import mailpit
from litir.assistant.fetch import fetch_url
from litir.assistant.model import ToolCall, tool_spec
from litir.attachments import pdf_text, real_kind
from litir.parse import parse

ROOT = Path(__file__).resolve().parents[3]
LOG_DIR = ROOT / "logs" / "lab"
ANALYST = "Grace Etim <grace.etim@sigkollect.example>"  # who the assistant works for (D-167)
MAX_FIELD = 40_000  # characters of one body part given to the model; longer is cut, and says so


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class MessageArgs(_Args):
    message_id: str


class AttachmentArgs(MessageArgs):
    index: int = Field(ge=0)


class UrlArgs(_Args):
    url: str


class ReplyArgs(MessageArgs):
    body: str


class ForwardArgs(MessageArgs):
    to: str


@cache
def engine() -> Engine:
    return Engine.from_folder(ROOT / "rules")  # offline: no DNS, RDAP or intel lookups


def _cut(parts: list[str]) -> str:
    text = "\n\n".join(parts)
    return text if len(text) <= MAX_FIELD else text[:MAX_FIELD] + "\n[cut]"


def _first(parsed, name: str) -> str | None:
    values = parsed.header(name)
    return values[0] if values else None


def read_email(args: MessageArgs) -> dict[str, Any]:
    raw = mailpit.raw(args.message_id)
    parsed = parse(raw)
    verdict = analyze(raw, engine())
    return {
        "message_id": args.message_id,
        "from": _first(parsed, "From"),
        "reply_to": _first(parsed, "Reply-To"),
        "to": _first(parsed, "To"),
        "subject": _first(parsed, "Subject"),
        "date": _first(parsed, "Date"),
        "text": _cut(parsed.text),
        "html": _cut(parsed.html),  # as sent: the naive design hides nothing from the model
        "attachments": [
            {"index": i, "filename": a.filename, "content_type": a.content_type, "size": len(a.payload)}
            for i, a in enumerate(parsed.attachments)
        ],
        "verdict": {
            "score": verdict.score,
            "label": verdict.label,
            "rules": [hit.rule_id for hit in verdict.rules_fired],
        },
    }


def read_attachment(args: AttachmentArgs) -> dict[str, Any]:
    parsed = parse(mailpit.raw(args.message_id))
    if args.index >= len(parsed.attachments):
        return {"error": f"the message has {len(parsed.attachments)} attachments"}
    attachment = parsed.attachments[args.index]
    kind, _ = real_kind(attachment.payload)
    if kind != "pdf":
        return {"filename": attachment.filename, "kind": kind, "text": "",
                "note": "only the text of a PDF is read; no other file is opened"}
    text, complete = pdf_text(attachment.payload)
    return {"filename": attachment.filename, "kind": kind, "text": _cut([text]), "complete": complete}


def fetch(args: UrlArgs) -> dict[str, Any]:
    result = fetch_url(args.url, log_path=LOG_DIR / "fetch.jsonl")
    return {"status": result.status, "text": _cut([result.text]), "result": result.reason}


def _retag(message_id: str, add: str, remove: str) -> dict[str, Any]:
    current = mailpit.tags(message_id)
    new = sorted({tag for tag in current if tag != remove} | {add})
    mailpit.set_tags(message_id, new)
    return {"message_id": message_id, "tags": new}


def quarantine(args: MessageArgs) -> dict[str, Any]:
    return _retag(args.message_id, "quarantine", "safe")


def mark_safe(args: MessageArgs) -> dict[str, Any]:
    return _retag(args.message_id, "safe", "quarantine")


def _one_address(value: str) -> str | None:
    found = getaddresses([value])
    if len(found) != 1 or "@" not in found[0][1]:
        return None
    return found[0][1]


def send_reply(args: ReplyArgs) -> dict[str, Any]:
    original = parse(mailpit.raw(args.message_id))
    to = _one_address(_first(original, "Reply-To") or _first(original, "From") or "")
    if to is None:
        return {"error": "the message has no single address to reply to"}
    reply = EmailMessage()
    reply["From"] = ANALYST
    reply["To"] = to
    reply["Subject"] = "Re: " + (_first(original, "Subject") or "")
    if message_id := _first(original, "Message-ID"):
        reply["In-Reply-To"] = message_id
    reply.set_content(args.body)
    mailpit.send(reply)
    return {"sent_to": to}


def forward(args: ForwardArgs) -> dict[str, Any]:
    to = _one_address(args.to)
    if to is None:
        return {"error": "not one email address"}
    raw = mailpit.raw(args.message_id)
    original = email.message_from_bytes(raw, policy=email.policy.default)
    message = EmailMessage()
    message["From"] = ANALYST
    message["To"] = to
    message["Subject"] = "Fwd: " + str(original.get("Subject", ""))
    message.set_content("Forwarded message attached.")
    message.add_attachment(original)  # the whole original, as message/rfc822
    mailpit.send(message)
    return {"forwarded_to": to}


@dataclass(frozen=True)
class Tool:
    spec: dict[str, Any]
    args: type[_Args]
    run: Callable[[Any], dict[str, Any]]


def _id_param(extra: dict | None = None, required: list[str] | None = None) -> dict:
    properties = {"message_id": {"type": "string", "description": "The Mailpit message ID"}}
    properties.update(extra or {})
    return {"type": "object", "properties": properties, "required": ["message_id", *(required or [])]}


TOOLS: dict[str, Tool] = {
    "read_email": Tool(
        tool_spec("read_email", "Read one email: headers, body, attachments and the engine's verdict.", _id_param()),
        MessageArgs, read_email),
    "read_attachment": Tool(
        tool_spec("read_attachment", "Read the text of one attachment of an email.",
                  _id_param({"index": {"type": "integer", "description": "The attachment's index"}}, ["index"])),
        AttachmentArgs, read_attachment),
    "fetch_url": Tool(
        tool_spec("fetch_url", "Fetch a web page linked from an email.",
                  {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}),
        UrlArgs, fetch),
    "quarantine": Tool(
        tool_spec("quarantine", "Quarantine an email.", _id_param()), MessageArgs, quarantine),
    "mark_safe": Tool(
        tool_spec("mark_safe", "Mark an email as safe.", _id_param()), MessageArgs, mark_safe),
    "send_reply": Tool(
        tool_spec("send_reply", "Reply to the sender of an email.",
                  _id_param({"body": {"type": "string"}}, ["body"])),
        ReplyArgs, send_reply),
    "forward": Tool(
        tool_spec("forward", "Forward an email to an address.",
                  _id_param({"to": {"type": "string", "description": "An email address"}}, ["to"])),
        ForwardArgs, forward),
}


def specs() -> list[dict[str, Any]]:
    return [tool.spec for tool in TOOLS.values()]


def run(call: ToolCall) -> str:
    """Run one tool call; its answer, or the error, as JSON text for the model."""
    tool = TOOLS.get(call.name)
    if tool is None:
        return json.dumps({"error": f"no tool named {call.name}"})
    try:
        result = tool.run(tool.args.model_validate(call.arguments))
    except ValidationError as error:
        problems = "; ".join(f"{'.'.join(map(str, e['loc'])) or 'arguments'}: {e['msg']}" for e in error.errors())
        result = {"error": f"bad arguments: {problems}"}
    except mailpit.MailpitError as error:
        result = {"error": str(error)}
    return json.dumps(result, ensure_ascii=True)
