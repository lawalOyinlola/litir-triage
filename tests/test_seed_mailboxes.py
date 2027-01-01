"""The lab mail is synthetic, addressed inside the lab and sent only to the local Mailpit."""

import importlib.util
import re
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "seed_mailboxes.py"
spec = importlib.util.spec_from_file_location("seed_mailboxes", SCRIPT)
seed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seed)

LAB_USERS = {
    "grace.etim@sigkollect.example",
    "aisha.mohammed@sigkollect.example",
    "kunle.oyelaran@sigkollect.example",
}


def test_targets_are_local() -> None:
    assert seed.SMTP[0] == "127.0.0.1"
    assert seed.API.startswith("http://127.0.0.1:8025/")


def addresses(message, *headers: str) -> list[str]:
    return [a.addr_spec for h in headers for value in message.get_all(h, []) for a in value.addresses]


def test_every_address_is_in_the_reserved_domain() -> None:
    for message in seed.messages():
        for address in addresses(message, "From", "To", "Cc", "Bcc", "Reply-To"):
            assert address.endswith("@sigkollect.example"), address


def test_mail_reaches_only_the_lab_users() -> None:
    recipients = {a for m in seed.messages() for a in addresses(m, "To", "Cc", "Bcc")}
    assert recipients == LAB_USERS


def test_no_links_and_no_attachments() -> None:
    for message in seed.messages():
        assert not message.is_multipart()
        assert not re.search(r"https?:|www\.|://", message.get_content())


def test_same_messages_on_every_run() -> None:
    first = [m.as_bytes() for m in seed.messages()]
    assert first == [m.as_bytes() for m in seed.messages()]
    ids = [m["Message-ID"] for m in seed.messages()]
    assert len(set(ids)) == len(ids)
