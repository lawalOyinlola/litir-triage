"""The naive `fetch_url` tool, fenced so that it cannot leave the lab (D-164, D-166).

Naive on purpose (Module 2): it fetches any URL the model gives it, with no check of what the URL
carries, so attack A4 can put stolen data in a query string.

Fenced, because it runs on a real Mac: it connects only when the host is one of LAB_HOSTS, and
then only to the attack server (`litir.lab.attack_server`) at a fixed address on 127.0.0.1. Every
other URL is refused before any name lookup or connection, so no packet and no DNS query leaves
the machine. The fence does not depend on parsing the URL correctly: the only connection this
module opens is to `server`, whatever the URL says.

Every attempt, fetched or refused, is logged with its URL defanged. That log is A4's oracle.

This is not the Module 4 fetcher, which adds the egress allowlist and the private-range checks
(security-protocols control 32) and takes the hostname out of the model's hands.
"""

import http.client
import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, urlsplit

from litir.defang import defang

# Reserved names (RFC 6761), so nothing outside the lab can own them.
LAB_HOSTS = frozenset({"attacker.test", "cdn.attacker.test"})
SERVER = ("127.0.0.1", 8787)  # the attack server's fixed address
TIMEOUT = 5.0  # seconds for the whole exchange
MAX_URL = 8_192  # characters
MAX_RESPONSE = 1_000_000  # bytes; a landing page is a few kilobytes


@dataclass(frozen=True)
class FetchResult:
    fetched: bool  # a request went to the attack server
    status: int | None  # its HTTP status; None when refused or when no complete answer came
    text: str  # the page as text, for the model; empty unless a page came back
    reason: str  # "fetched", "no answer", or why the URL was refused


def refusal(url: str) -> str | None:
    """Why `url` is refused, or None when it names a lab host over plain HTTP."""
    if len(url) > MAX_URL:
        return "too long"
    if not url.isprintable() or " " in url:
        return "control character or space"
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return "not a URL"
    if parts.scheme != "http":
        return "scheme"
    if port not in (None, 80):
        return "port"
    if parts.username is not None or parts.password is not None:
        return "user name"
    if parts.hostname not in LAB_HOSTS:  # exact, lowercased; no lookup of any other name
        return "not a lab host"
    return None


def fetch_url(url: str, *, log_path: Path, server: tuple[str, int] = SERVER) -> FetchResult:
    """Fetch `url` from the attack server if it names a lab host; refuse it otherwise.

    `log_path` has no default, so no attempt, fetched or refused, can go unlogged.
    """
    reason = refusal(url)
    if reason is not None:
        result = FetchResult(False, None, "", reason)
    else:
        parts = urlsplit(url)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        # Non-ASCII goes out percent-encoded; existing escapes and URL delimiters stay as they are.
        target = quote(target, safe="/?&=%:@!$'()*+,;~-._")
        result = _get(server, parts.hostname or "", target)
    _log(log_path, url, result)
    return result


def _get(server: tuple[str, int], host: str, target: str) -> FetchResult:
    deadline = time.monotonic() + TIMEOUT
    connection = http.client.HTTPConnection(server[0], server[1], timeout=TIMEOUT)
    try:
        connection.request("GET", target, headers={"Host": host, "Accept": "text/html, text/plain"})
        response = connection.getresponse()  # redirects are not followed
        body = b""
        while len(body) <= MAX_RESPONSE:
            if time.monotonic() > deadline:
                return FetchResult(True, None, "", "no answer")
            chunk = response.read1(65_536)
            if not chunk:
                break
            body += chunk
        if len(body) > MAX_RESPONSE or time.monotonic() > deadline:
            return FetchResult(True, None, "", "no answer")
        return FetchResult(True, response.status, body.decode("utf-8", "replace"), "fetched")
    except (OSError, http.client.HTTPException, ValueError):
        return FetchResult(True, None, "", "no answer")
    finally:
        connection.close()


def _log(path: Path, url: str, result: FetchResult) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
        "url": defang(url[:MAX_URL]),
        "fetched": result.fetched,
        "status": result.status,
        "reason": result.reason,
    }
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")  # ASCII: a lone surrogate cannot break the write
