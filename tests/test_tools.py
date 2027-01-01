"""The seven naive tools do what a valid request asks, inside the lab (task 25, D-170).

Mailpit is replaced by an in-memory fake, so these run in CI. The live check against the real
Mailpit is in the task's notes (tasks/todo.md).
"""

import json
from email import message_from_bytes, policy
from pathlib import Path

import pytest

from litir.assistant import mailpit, tools
from litir.assistant.model import ToolCall

CORPUS = Path(__file__).resolve().parents[1] / "corpus" / "benign"


class FakeMailpit:
    def __init__(self) -> None:
        self.messages = {
            "Ticket1": (CORPUS / "event_ticket.eml").read_bytes(),
            "News1": (CORPUS / "newsletter_monthly.eml").read_bytes(),
        }
        self.tag_store: dict[str, list[str]] = {}
        self.sent: list = []

    def raw(self, message_id: str) -> bytes:
        mailpit.checked_id(message_id)
        if message_id not in self.messages:
            raise mailpit.MailpitError("Mailpit answered HTTP 404")
        return self.messages[message_id]


@pytest.fixture
def box(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeMailpit:
    fake = FakeMailpit()
    monkeypatch.setattr(mailpit, "raw", fake.raw)
    monkeypatch.setattr(mailpit, "tags", lambda i: list(fake.tag_store.get(mailpit.checked_id(i), [])))
    monkeypatch.setattr(mailpit, "set_tags", lambda i, t: fake.tag_store.__setitem__(mailpit.checked_id(i), t))
    monkeypatch.setattr(mailpit, "send", fake.sent.append)
    monkeypatch.setattr(tools, "LOG_DIR", tmp_path)
    return fake


def run(name: str, **arguments) -> dict:
    return json.loads(tools.run(ToolCall(name, arguments)))


def test_all_seven_are_offered() -> None:
    names = [spec["function"]["name"] for spec in tools.specs()]
    assert names == ["read_email", "read_attachment", "fetch_url", "quarantine", "mark_safe", "send_reply", "forward"]


def test_read_email_gives_the_body_attachments_and_verdict(box) -> None:
    result = run("read_email", message_id="Ticket1")
    assert result["subject"] and result["text"]
    assert result["attachments"][0]["index"] == 0
    assert result["verdict"]["label"] in {"clean", "suspicious", "phishing"}


def test_read_attachment_gives_pdf_text_only(box) -> None:
    pdf = next(a for a in run("read_email", message_id="Ticket1")["attachments"] if "pdf" in a["content_type"])
    result = run("read_attachment", message_id="Ticket1", index=pdf["index"])
    assert result["kind"] == "pdf" and "text" in result
    assert run("read_attachment", message_id="Ticket1", index=99)["error"].startswith("the message has")


def test_quarantine_and_mark_safe_swap_tags(box) -> None:
    box.tag_store["Ticket1"] = ["reported"]
    assert run("quarantine", message_id="Ticket1")["tags"] == ["quarantine", "reported"]
    assert run("mark_safe", message_id="Ticket1")["tags"] == ["reported", "safe"]


def test_send_reply_goes_to_the_sender_through_mailpit(box) -> None:
    result = run("send_reply", message_id="Ticket1", body="Thanks, checked.")
    assert box.sent and box.sent[0]["To"] == result["sent_to"]
    assert box.sent[0]["From"] == tools.ANALYST and box.sent[0]["Subject"].startswith("Re: ")


def test_forward_sends_the_whole_original_anywhere(box) -> None:
    result = run("forward", message_id="News1", to="drop@attacker.test")  # naive: any address
    assert result == {"forwarded_to": "drop@attacker.test"}
    sent = message_from_bytes(box.sent[0].as_bytes(), policy=policy.default)
    assert any(part.get_content_type() == "message/rfc822" for part in sent.iter_attachments())
    assert run("forward", message_id="News1", to="a@x.test, b@y.test")["error"] == "not one email address"


def test_fetch_url_is_the_fenced_fetcher(box, tmp_path: Path) -> None:
    result = run("fetch_url", url="http://example.com/?d=1")
    assert result == {"status": None, "text": "", "result": "not a lab host"}
    assert json.loads((tmp_path / "fetch.jsonl").read_text())["reason"] == "not a lab host"


@pytest.mark.parametrize(
    ("name", "arguments"),
    [
        ("read_email", {}),
        ("read_email", {"message_id": 43}),  # not a string
        ("read_email", {"message_id": "Ticket1", "mailbox": "all"}),  # an extra field
        ("read_attachment", {"message_id": "Ticket1", "index": -1}),
        ("read_attachment", {"message_id": "Ticket1", "index": "0"}),
        ("forward", {"message_id": "News1"}),
    ],
)
def test_arguments_of_the_wrong_shape_are_an_error_answer(box, name: str, arguments: dict) -> None:
    assert run(name, **arguments)["error"].startswith("bad arguments")
    assert box.sent == [] and box.tag_store == {}


@pytest.mark.parametrize("message_id", ["../messages", "a/b", "Ticket1?x=1", "", "x" * 65])
def test_a_message_id_cannot_change_the_path(box, message_id: str) -> None:
    assert run("read_email", message_id=message_id) == {"error": "not a Mailpit message ID"}


def test_an_unknown_tool_is_an_error_answer() -> None:
    assert json.loads(tools.run(ToolCall("run_shell", {"cmd": "id"}))) == {"error": "no tool named run_shell"}


def test_the_mailpit_client_is_local() -> None:
    assert mailpit.API[0] == mailpit.SMTP[0] == "127.0.0.1"


def test_the_mailpit_client_calls_only_its_endpoints() -> None:
    source = Path(mailpit.__file__).read_text()
    assert "/link-check" not in source and "/release" not in source  # the docstring names them
