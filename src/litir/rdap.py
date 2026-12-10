"""Domain age from RDAP, the registries' JSON service that replaced WHOIS (task 7, D-141).

A live lookup tells the domain's registry that someone is checking that domain, and a phisher may
run the registry. So nothing here runs unless the caller passes a `LiveRdap`: only the CLI does,
and only when asked (task 11). Tests use `FixedRdap`.

The outbound request is narrow (security-protocols, control 32):
- The server comes from IANA's bootstrap file, vendored in `data/rdap-dns.json`, and only its
  HTTPS entries are used. The email chooses the domain, so at most it chooses which listed
  registry is asked; it cannot name a host.
- The domain must be plain ASCII letters, digits and hyphens before it goes into the URL path.
- Redirects are refused, the whole exchange has one deadline, and the body is capped at 1 MB.
- Any failure gives None. No error text or response body is returned or logged.
"""

import json
import re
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
        request = urllib.request.Request(
            url, headers={"Accept": "application/rdap+json", "User-Agent": "litir"}
        )
        deadline = time.monotonic() + self._timeout
        body = b""
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                if response.status != 200:
                    return None
                # The socket timeout is per read, so a server that sends a byte at a time could
                # stretch it; the deadline bounds the whole exchange.
                while len(body) <= MAX_RESPONSE:
                    if time.monotonic() > deadline:
                        return None
                    chunk = response.read1(65_536)  # what has arrived, not a full 64 KB
                    if not chunk:
                        break
                    body += chunk
        except (urllib.error.URLError, OSError, ValueError):
            return None
        if len(body) > MAX_RESPONSE:
            return None
        return registration_date(body)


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
        except ValueError:
            return None
        return when.replace(tzinfo=UTC) if when.tzinfo is None else when.astimezone(UTC)
    return None


def domain_age_days(domain: str | None, rdap: Rdap, now: datetime) -> int | None:
    """Whole days since the From domain's organisational domain was registered."""
    if not domain:
        return None
    when = rdap.registered(organisational_domain(domain))
    if when is None:
        return None
    return max(0, (now - when).days)  # a date in the future is the registry's error, not age
