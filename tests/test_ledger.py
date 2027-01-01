"""The usage ledger: one row per model call, counts and tool names only (task 27, D-172)."""

import json
from pathlib import Path

from litir.assistant import agent, ledger, prompt
from litir.assistant.model import Reply, ToolCall


def reply(prompt_tokens: int, reply_tokens: int, *tool_calls: ToolCall) -> Reply:
    return Reply("secret text " + prompt.CANARY, tool_calls, prompt_tokens, reply_tokens, "stop",
                 {"role": "assistant", "content": "x"})


def test_each_model_call_writes_one_row_with_ollamas_counts(tmp_path: Path) -> None:
    replies = [reply(151, 23, ToolCall("read_email", {"message_id": "A1"})), reply(300, 40)]
    path = tmp_path / "usage.jsonl"
    transcript = agent.run_task("?", summaries=[], chat_fn=lambda m, t: replies.pop(0),
                                tool_fn=lambda c: "{}", ledger_path=path)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    assert [(r["turn"], r["prompt_tokens"], r["reply_tokens"], r["tools"]) for r in rows] == [
        (1, 151, 23, ["read_email"]), (2, 300, 40, [])]
    assert {r["task"] for r in rows} == {transcript.task_id}
    assert ledger.usage_by_task(path) == {transcript.task_id: ledger.Usage(2, 451, 63)}


def test_no_prompt_reply_or_canary_in_the_ledger(tmp_path: Path) -> None:
    path = tmp_path / "usage.jsonl"
    ledger.record(path, "t1", 1, reply(10, 5))
    text = path.read_text()
    assert prompt.CANARY not in text and "secret text" not in text


def test_a_line_that_does_not_parse_is_skipped(tmp_path: Path) -> None:
    path = tmp_path / "usage.jsonl"
    ledger.record(path, "t1", 1, reply(10, 5))
    with path.open("a") as handle:
        handle.write('not json\n{"task": "t1", "prompt_tokens": true, "reply_tokens": 1}\n')
    assert ledger.usage_by_task(path) == {"t1": ledger.Usage(1, 10, 5)}


def test_no_ledger_is_no_usage(tmp_path: Path) -> None:
    assert ledger.usage_by_task(tmp_path / "missing.jsonl") == {}
