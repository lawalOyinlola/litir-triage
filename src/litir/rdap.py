"""Domain age from RDAP, the registries' JSON service that replaced WHOIS (task 7, D-141).

A live lookup tells the domain's registry that someone is checking that domain, and a phisher may
run the registry. So nothing here runs unless the caller passes a `LiveRdap`: only the CLI does,
and only when asked (task 11). Tests use `FixedRdap`.

The outbound request is narrow (security-protocols, control 32):
- The server comes from IANA's bootstrap file, vendored in `data/rdap-dns.json`, and only its
  HTTPS entries are used. The email chooses the domain, so at most it chooses which listed
  registry is asked; it cannot name a host.
- The domain must be plain ASCII letters, digits and hyphens before it goes into the URL path.
- Redirects are refused and the body is capped at 1 MB. The whole exchange (name lookup,
  connection, headers and body) runs in a worker thread that the caller waits for only until the
  deadline, and an answer that arrives after it is not used. A late worker is left to stop on
  its own: every socket call in it has a timeout, and the body loop checks the deadline.
- Any failure gives None. No error text or response body is returned or logged.
"""

import http.client
import json
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cache
from importlib.resources import files
from typing import Protocol

from litir.domains import organisational_domain

RDAP_TIMEOUT = 5.0  # seconds for the whole exchange
MAX_RESPONSE = 1_000_000  # bytes; a domain record is a few kilobytes
MAX_WORKERS = 4  # lookups in flight at once, late ones included
# A worker that missed its deadline keeps running until its socket times out. Over a folder of
# emails those could pile up, so a lookup that finds every slot taken gives None at once.
_SLOTS = threading.BoundedSemaphore(MAX_WORKERS)
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?=.{{1,253}}$)(?:{_LABEL}\.)+{_LABEL}")


class Rdap(Protocol):
    def registered(self, domain: str) -> datetime | None:
        """When `domain` was registered, in UTC, or None when there is no usable answer."""


@dataclass
class FixedRdap:
    """Fixed answers for tests: {domain: registration time}."""

    dates: dict[str, datetime] = field(default_factory=dict)

    def registered(self, domain: str) -> datetime | None:
        return self.dates.get(domain)


@cache
def _servers() -> dict[str, str]:
    """Top-level domain to its RDAP base URL, HTTPS only."""
    data = json.loads(files("litir.data").joinpath("rdap-dns.json").read_text(encoding="utf-8"))
    servers = {}
    for tlds, urls in data["services"]:
        secure = [u for u in urls if u.startswith("https://")]
        if secure:
            base = secure[0] if secure[0].endswith("/") else secure[0] + "/"
            for tld in tlds:
                servers[tld.lower()] = base
    return servers


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # urllib then raises HTTPError for the 3xx, and the lookup gives None


class LiveRdap:
    def __init__(self, timeout: float = RDAP_TIMEOUT) -> None:
        self._timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect)

    def url(self, domain: str) -> str | None:
        """The query URL, or None for a domain that cannot be asked about."""
        if not _DOMAIN.fullmatch(domain):
            return None
        base = _servers().get(domain.rsplit(".", 1)[-1])
        return f"{base}domain/{domain}" if base else None

    def registered(self, domain: str) -> datetime | None:
        url = self.url(domain)
        if url is None:
            return None
        if not _SLOTS.acquire(blocking=False):  # never wait: the caller's deadline still holds
            return None
        deadline = time.monotonic() + self._timeout
        result: list[bytes] = []
        worker = threading.Thread(target=self._run, args=(url, deadline, result), daemon=True)
        try:
            worker.start()
        except RuntimeError:  # no thread could be started
            _SLOTS.release()
            return None
        worker.join(max(0.0, deadline - time.monotonic()))
        if worker.is_alive() or not result or time.monotonic() > deadline:
            return None
        return registration_date(result[0])

    def _run(self, url: str, deadline: float, result: list[bytes]) -> None:
        try:
            self._fetch(url, deadline, result)
        finally:
            _SLOTS.release()  # when the worker ends, on time or late

    def _fetch(self, url: str, deadline: float, result: list[bytes]) -> None:
        """Put the body in `result` if the whole exchange finishes in time; else leave it empty."""
        request = urllib.request.Request(
            url, headers={"Accept": "application/rdap+json", "User-Agent": "litir"}
        )
        body = b""
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                if response.status != 200:
                    return
                while len(body) <= MAX_RESPONSE:
                    if time.monotonic() > deadline:
                        return
                    chunk = response.read1(65_536)  # what has arrived, not a full 64 KB
                    if not chunk:
                        break
                    body += chunk
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
            return
        if len(body) <= MAX_RESPONSE and time.monotonic() <= deadline:
            result.append(body)


def registration_date(body: bytes) -> datetime | None:
    """The "registration" event of an RDAP domain record (RFC 9083 4.5), in UTC."""
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return None
    events = data.get("events") if isinstance(data, dict) else None
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict) or event.get("eventAction") != "registration":
            continue
        value = event.get("eventDate")
        if not isinstance(value, str):
            return None
        try:
            when = datetime.fromisoformat(value)
            # Year 1 with a positive offset falls before datetime's range once moved to UTC.
            return when.replace(tzinfo=UTC) if when.tzinfo is None else when.astimezone(UTC)
        except (ValueError, OverflowError):
            return None
    return None


def domain_age_days(domain: str | None, rdap: Rdap, now: datetime) -> int | None:
    """Whole days since the From domain's organisational domain was registered."""
    if not domain:
        return None
    when = rdap.registered(organisational_domain(domain))
    if when is None:
        return None
    return max(0, (now - when).days)  # a date in the future is the registry's error, not age
