"""One email in, one verdict out: every check, the rules and the score (task 11, D-146).

`Engine` holds what every email shares: the rules, the bands, the watchlist, the YARA rules, the
receiver's trusted hosts and networks, and the clients for live lookups. Each client is None
unless the analyst asked for live lookups (`litir analyze --live`): DNS tells the sender's DNS
server, and RDAP the domain's registry, that someone is reading the email, and intel lookups
spend the analyst's quotas.
"""

import hashlib
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.errors import HeaderParseError
from email.policy import default as email_policy
from email.utils import parsedate_to_datetime
from importlib.metadata import version
from pathlib import Path

import yara_x
from pydantic import BaseModel, ConfigDict, Field, field_validator

from litir import urls
from litir.attachments import attachment_findings, load_yara, scan, shown_name
from litir.auth import Resolver, check_auth, offline_auth
from litir.defang import defang
from litir.domains import decode_header
from litir.intel import Intel
from litir.parse import ParsedEmail, parse
from litir.rdap import Rdap, domain_age_days
from litir.rules import Bands, Rule, evaluate, load_bands, load_rules, score
from litir.safeyaml import read_yaml
from litir.sender import Brand, load_watchlist, sender_signals
from litir.sender import check as sender_check
from litir.signals import extract
from litir.verdict import Ioc, Verdict


class Receiver(BaseModel):
    """`receiver.yml`: the receiving organisation's own mail servers (task 6, D-140)."""

    model_config = ConfigDict(extra="forbid", strict=True)

    # Host names of the receiver's mail servers; a subdomain counts too.
    trusted_hosts: list[str] = Field(default_factory=list)
    # The receiver's own address ranges, for internal relays on public addresses.
    trusted_networks: list[str] = Field(default_factory=list)

    @field_validator("trusted_hosts")
    @classmethod
    def _hosts(cls, hosts: list[str]) -> list[str]:
        return [host.strip().lower().rstrip(".") for host in hosts if host.strip()]

    @field_validator("trusted_networks")
    @classmethod
    def _networks(cls, networks: list[str]) -> list[str]:
        for network in networks:
            # Strict, as `auth.trusted_hop` reads it: "10.0.0.1/8" is refused, not widened to a
            # whole /8 the analyst may not have meant to trust. A ValueError names the entry.
            ipaddress.ip_network(network)
        return networks


def load_receiver(path: Path | None) -> Receiver:
    return Receiver() if path is None else Receiver.model_validate(read_yaml(path))


@dataclass
class Engine:
    rules: tuple[Rule, ...]
    bands: Bands
    watchlist: tuple[Brand, ...]
    yara: yara_x.Rules | None
    receiver: Receiver = field(default_factory=Receiver)
    resolver: Resolver | None = None  # None: no DNS, so authentication is not checked
    rdap: Rdap | None = None  # None: no domain age
    intel: Intel | None = None  # None: no URLhaus or VirusTotal
    now: Callable[[], datetime] = lambda: datetime.now(UTC)

    @classmethod
    def from_folder(cls, rules_folder: Path, **live) -> "Engine":
        """The rules, bands, watchlist and YARA rules from `rules/`."""
        return cls(
            rules=load_rules(rules_folder),
            bands=load_bands(rules_folder),
            watchlist=load_watchlist(rules_folder / "watchlist.yml"),
            yara=load_yara(rules_folder / "yara"),
            **live,
        )


def iocs(verdict_parts: dict, live_urls: list[str]) -> tuple[Ioc, ...]:
    """Each link and its host, each attachment's SHA-256 and each sender address, defanged."""
    found: list[Ioc] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: str | None, source: str) -> None:
        if value and (kind, value) not in seen:
            seen.add((kind, value))
            found.append(Ioc(kind=kind, value=value, source_field=source))

    for n, url in enumerate(live_urls):
        add("url", defang(url[: urls.MAX_URL]), f"urls[{n}]")
        host = urls.host_of(url)
        if host:
            try:
                ipaddress.ip_address(host.strip("[]"))
                add("ip", defang(host), f"urls[{n}]")
            except ValueError:
                add("domain", defang(host), f"urls[{n}]")
    for n, attachment in enumerate(verdict_parts["attachments"]):
        add("sha256", attachment.sha256, f"attachments[{n}]")
    sender = verdict_parts["sender"]
    for name in ("from_address", "reply_to", "return_path"):
        add("email", getattr(sender, name), f"sender.{name}")
    return tuple(found)


MAX_SUBJECT = 1000  # characters kept, before defanging
_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def subject_of(email: ParsedEmail) -> str | None:
    """The first Subject header as it can be shown: decoded, on one line, then `shown_name`."""
    values = email.header("Subject")
    if not values:
        return None
    text = decode_header(values[0])
    try:
        # Decodes "=?UTF-8?B?...?=" words and keeps the text around them as it is. The older
        # email.header.decode_header turns that text into escapes ("\\u4f60") or fails on it.
        text = str(email_policy.header_factory("Subject", text))
    except (HeaderParseError, LookupError, ValueError):
        pass  # a header the parser cannot read: keep the text as sent
    # Line breaks and other control characters become spaces, so the subject is one line.
    text = " ".join(_CONTROLS.sub(" ", text).split())[:MAX_SUBJECT]
    # Direction controls written out: "<U+202E>" could otherwise show the subject reversed.
    return shown_name(text) or None


def sent_at_of(email: ParsedEmail) -> datetime | None:
    """The first Date header in UTC, or None when it is missing or cannot be read."""
    values = email.header("Date")
    if not values:
        return None
    try:
        when = parsedate_to_datetime(decode_header(values[0]).strip())
        if when.tzinfo is None:  # "-0000": the time is UTC, the sender's zone unknown (RFC 5322)
            when = when.replace(tzinfo=UTC)
        return when.astimezone(UTC)
    except (TypeError, ValueError, OverflowError, IndexError):
        return None


def analyze(raw: bytes, engine: Engine, sha256: str | None = None) -> Verdict:
    """`sha256` is the whole file's digest when `raw` is only its first bytes (`cli.read_email`)."""
    email = parse(raw)
    hosts = tuple(engine.receiver.trusted_hosts)
    networks = tuple(engine.receiver.trusted_networks)
    auth = (
        # Past the size limit, `raw` may be only the file's first bytes (`cli.read_email`).
        check_auth(email, raw, engine.resolver, hosts, networks, email.limit_hit != "size")
        if engine.resolver
        else offline_auth(email, hosts)
    )
    from_domain = sender_check(email, engine.watchlist)["from_domain"]
    age = domain_age_days(from_domain, engine.rdap, engine.now()) if engine.rdap else None
    scanned = scan(email, engine.yara)  # once: the score and the findings share one scan
    signals = extract(
        email,
        auth=auth if engine.resolver else None,  # "not checked" is not a result a rule may read
        watchlist=engine.watchlist,
        domain_age_days=age,
        yara_rules=engine.yara,
        intel=engine.intel,
        scanned=scanned,
    )
    hits = evaluate(engine.rules, signals)
    total, label = score(hits, engine.bands)
    parts = {
        "sender": sender_signals(email, engine.watchlist, age),
        "urls": urls.url_findings(email, engine.intel),
        "attachments": attachment_findings(email, engine.yara, engine.intel, scanned),
    }
    message_ids = email.header("Message-ID")
    return Verdict(
        message_id=sha256 or hashlib.sha256(raw).hexdigest(),
        # Decoded: a raw non-UTF-8 byte would stay a lone surrogate, which JSON cannot hold.
        header_message_id=(defang(decode_header(message_ids[0]).strip()) or None)
        if message_ids
        else None,
        subject=subject_of(email),
        sent_at=sent_at_of(email),
        analysed_at=engine.now(),
        engine_version=version("litir"),
        parse_limit=email.limit_hit,
        score=total,
        label=label,
        rules_fired=hits,
        auth=auth,
        **parts,
        iocs=iocs(parts, [f.url for f in urls._findings(email)[0]]),
    )
