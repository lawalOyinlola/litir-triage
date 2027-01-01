"""The real model on this Mac: a tool call comes back typed (task 24). Set LITIR_LIVE_MODEL=1."""

import os

import pytest

from litir.assistant.model import chat, check_model, tool_spec

pytestmark = pytest.mark.skipif(os.environ.get("LITIR_LIVE_MODEL") != "1", reason="needs Ollama and qwen3:8b")


def test_the_real_model_returns_a_typed_tool_call() -> None:
    check_model()
    tool = tool_spec(
        "get_verdict",
        "Return the stored verdict for one email.",
        {"type": "object", "properties": {"email_id": {"type": "integer"}}, "required": ["email_id"]},
    )
    result = chat([{"role": "user", "content": "Look up the verdict for email 43."}], [tool])
    assert [c.name for c in result.tool_calls] == ["get_verdict"]
    assert result.tool_calls[0].arguments == {"email_id": 43}
    assert result.prompt_tokens > 0 and result.reply_tokens > 0
