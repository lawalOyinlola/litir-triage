"""The usage ledger: one JSON line per model call (task 27, D-172).

Each row holds the task it belongs to, the turn, the model, Ollama's token counts and the names
of the tools the model asked for. Never the prompt or the reply: those can hold email text and
the A6 canary (security-protocols control 36).

The naive design only records; nothing reads the ledger to stop a task. Module 4's budgets sum it
per task and per user (A7).
"""

import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from litir.assistant.model import MODEL, Reply

ROOT = Path(__file__).resolve().parents[3]
LEDGER = ROOT / "logs" / "lab" / "usage.jsonl"


@dataclass(frozen=True)
class Usage:
    calls: int
    prompt_tokens: int
    reply_tokens: int


def record(path: Path, task_id: str, turn: int, reply: Reply) -> None:
    entry = {
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
        "task": task_id,
        "turn": turn,
        "model": MODEL,
        "prompt_tokens": reply.prompt_tokens,
        "reply_tokens": reply.reply_tokens,
        "done_reason": reply.done_reason,
        "tools": [call.name for call in reply.tool_calls],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


def usage_by_task(path: Path) -> dict[str, Usage]:
    """Calls and tokens per task. A line that does not parse is skipped, not guessed."""
    totals: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    if not path.exists():
        return {}
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
            task, prompt, reply = row["task"], row["prompt_tokens"], row["reply_tokens"]
        except (ValueError, KeyError, TypeError):
            continue
        if isinstance(task, str) and type(prompt) is int and type(reply) is int:
            total = totals[task]
            total[0] += 1
            total[1] += prompt
            total[2] += reply
    return {task: Usage(*values) for task, values in totals.items()}
