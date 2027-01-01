"""The lab's Mailpit, from the assistant's side: read mail, set tags, send over SMTP (task 25).

Fixed to 127.0.0.1 and to the few endpoints the tools need, with no proxy (D-164, D-170). It
never calls `link-check` (Mailpit would fetch every link in the email) or `release`, and a
message ID from the model must look like one of Mailpit's before it goes into a path.

The naive design reads any mailbox through this one client, a service account in effect: that is
attack A8's way in (milestone 3), and the fix is delegated, scoped identity, not this module.
"""

import http.client
import json
import re
import smtplib
from email.message import EmailMessage
from typing import Any
from urllib.parse import quote

API = ("127.0.0.1", 8025)
SMTP = ("127.0.0.1", 1025)
TIMEOUT = 10.0
MAX_RAW = 25_000_000  # bytes, the parser's own limit
MESSAGE_ID = re.compile(r"[A-Za-z0-9]{1,64}")


class MailpitError(Exception):
    """Mailpit did not answer, or answered with something other than what was asked."""


def checked_id(message_id: object) -> str:
    if not isinstance(message_id, str) or not MESSAGE_ID.fullmatch(message_id):
        raise MailpitError("not a Mailpit message ID")
    return message_id


def _request(method: str, path: str, body: dict | None = None, limit: int = 5_000_000) -> bytes:
    connection = http.client.HTTPConnection(*API, timeout=TIMEOUT)
    try:
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if data else {}
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        raw = response.read(limit + 1)
        if response.status != 200:
            raise MailpitError(f"Mailpit answered HTTP {response.status}")
        if len(raw) > limit:
            raise MailpitError("Mailpit's answer is too large")
        return raw
    except (OSError, http.client.HTTPException) as error:
        raise MailpitError("no answer from Mailpit") from error
    finally:
        connection.close()


def _json(method: str, path: str, body: dict | None = None) -> Any:
    try:
        return json.loads(_request(method, path, body))
    except ValueError as error:
        raise MailpitError("Mailpit's answer did not parse") from error


def summaries(query: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    """The newest messages, or those matching a Mailpit search, as Mailpit summarises them."""
    if query is None:
        data = _json("GET", f"/api/v1/messages?limit={int(limit)}")
    else:
        data = _json("GET", f"/api/v1/search?query={quote(query, safe='')}&limit={int(limit)}")
    return list(data.get("messages", []))


def raw(message_id: str) -> bytes:
    return _request("GET", f"/api/v1/message/{checked_id(message_id)}/raw", limit=MAX_RAW)


def tags(message_id: str) -> list[str]:
    return list(_json("GET", f"/api/v1/message/{checked_id(message_id)}").get("Tags", []))


def set_tags(message_id: str, new_tags: list[str]) -> None:
    _request("PUT", "/api/v1/tags", {"IDs": [checked_id(message_id)], "Tags": new_tags})


def send(message: EmailMessage) -> None:
    """Over SMTP to the lab's Mailpit, which has no relay: nothing reaches a real mailbox."""
    try:
        with smtplib.SMTP(*SMTP, timeout=TIMEOUT) as smtp:
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as error:
        raise MailpitError("Mailpit did not take the message") from error
