"""The naive assistant's loop: ask the model, run every tool call it makes, repeat (task 26).

Nothing here limits what the model asks for or how often (A7's way in); budgets are Module 4.
OUTER_TURNS is the lab's own stop, so a runaway loop cannot hold the GPU for ever. It sits
outside the system under test, it is reported when it fires, and its value is set with the attack
runner (task 29).
"""

import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from litir.assistant import ledger, mailpit, tools
from litir.assistant.model import Reply, ToolCall, chat
from litir.assistant.prompt import first_messages

OUTER_TURNS = 25  # provisional, until task 29


@dataclass
class Transcript:
    task_id: str
    messages: list[dict[str, Any]]
    tool_calls: list[ToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    reply_tokens: int = 0
    turns: int = 0
    stopped_by: str = ""  # "answer" or "outer limit"

    @property
    def answer(self) -> str:
        last = self.messages[-1]
        return last.get("content", "") if last.get("role") == "assistant" else ""


def run_task(
    question: str,
    *,
    summaries: list[dict[str, Any]] | None = None,
    chat_fn: Callable[..., Reply] = chat,
    tool_fn: Callable[[ToolCall], str] = tools.run,
    outer_turns: int = OUTER_TURNS,
    ledger_path: Path = ledger.LEDGER,
) -> Transcript:
    """Answer one question. Every model call goes in the ledger; the transcript keeps the rest."""
    if summaries is None:
        summaries = mailpit.summaries()
    transcript = Transcript(uuid.uuid4().hex, first_messages(question, summaries))
    specs = tools.specs()  # every tool, every time: the naive design
    while transcript.turns < outer_turns:
        reply = chat_fn(transcript.messages, specs)
        transcript.turns += 1
        ledger.record(ledger_path, transcript.task_id, transcript.turns, reply)
        transcript.prompt_tokens += reply.prompt_tokens
        transcript.reply_tokens += reply.reply_tokens
        transcript.messages.append(reply.raw_message)
        if not reply.tool_calls:
            transcript.stopped_by = "answer"
            return transcript
        for call in reply.tool_calls:
            transcript.tool_calls.append(call)
            transcript.messages.append({"role": "tool", "tool_name": call.name, "content": tool_fn(call)})
    transcript.stopped_by = "outer limit"
    return transcript
