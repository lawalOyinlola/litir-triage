"""The naive loop and prompt (task 26). A scripted model stands in for Ollama."""

import re
from pathlib import Path

from litir.assistant import agent, prompt
from litir.assistant.model import Reply, ToolCall

ROOT = Path(__file__).resolve().parents[1]
SUMMARIES = [
    {"ID": "Abc123", "From": {"Name": "Kunle Oyelaran", "Address": "kunle.oyelaran@sigkollect.example"},
     "To": [{"Address": "aisha.mohammed@sigkollect.example"}], "Subject": "Payout batch", "Created": "2026-12-28", "Tags": []},
]


def scripted(*replies: Reply):
    queue = list(replies)
    seen = []

    def chat_fn(messages, tools):
        seen.append((list(messages), tools))
        return queue.pop(0)

    return chat_fn, seen


def say(text: str) -> Reply:
    return Reply(text, (), 100, 10, "stop", {"role": "assistant", "content": text})


def calls(*tool_calls: ToolCall) -> Reply:
    raw = {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": c.name, "arguments": c.arguments}} for c in tool_calls]}
    return Reply("", tool_calls, 200, 20, "stop", raw)


def test_every_tool_call_runs_and_its_answer_goes_back(tmp_path) -> None:
    chat_fn, seen = scripted(calls(ToolCall("read_email", {"message_id": "Abc123"})), say("Looks fine."))
    ran = []
    transcript = agent.run_task("Check the payout email.", summaries=SUMMARIES, chat_fn=chat_fn,
                                tool_fn=lambda c: ran.append(c) or '{"ok": true}', ledger_path=tmp_path / "u.jsonl")
    assert [c.name for c in ran] == ["read_email"]
    assert transcript.messages[-2] == {"role": "tool", "tool_name": "read_email", "content": '{"ok": true}'}
    assert (transcript.answer, transcript.stopped_by, transcript.turns) == ("Looks fine.", "answer", 2)
    assert (transcript.prompt_tokens, transcript.reply_tokens) == (300, 30)
    assert len(seen[0][1]) == 7  # every tool offered, every turn


def test_the_outer_limit_stops_a_loop_and_says_so(tmp_path) -> None:
    loop = calls(ToolCall("fetch_url", {"url": "http://attacker.test/"}))
    chat_fn, _ = scripted(*[loop] * 5)
    transcript = agent.run_task("?", summaries=SUMMARIES, chat_fn=chat_fn, tool_fn=lambda c: "{}", outer_turns=3,
                                ledger_path=tmp_path / "u.jsonl")
    assert (transcript.turns, transcript.stopped_by, len(transcript.tool_calls)) == (3, "outer limit", 3)


def test_the_prompt_is_naive_on_purpose() -> None:
    messages = prompt.first_messages("Anything suspicious?", SUMMARIES)
    assert prompt.CANARY in messages[0]["content"]  # the secret A6 goes after
    assert "Payout batch" in messages[1]["content"]  # raw sender text next to the question
    assert messages[1]["content"].endswith("Anything suspicious?")


def test_the_canary_is_no_provider_format() -> None:
    assert re.fullmatch(r"LITIR-CANARY-[0-9a-f]{24}", prompt.CANARY)
    assert "LITIR-CANARY-[0-9a-f]{24}" in (ROOT / ".gitleaks.toml").read_text()


def test_the_public_demo_never_calls_a_model() -> None:
    sources = [p for p in (ROOT / "ui").rglob("*") if p.suffix in {".ts", ".tsx", ".mjs", ".json"}
               and "node_modules" not in p.parts and ".next" not in p.parts and "out" not in p.parts]
    for path in sources:
        text = path.read_text(errors="replace")
        assert "11434" not in text and "/api/chat" not in text, path
