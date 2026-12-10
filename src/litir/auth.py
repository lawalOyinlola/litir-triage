"""SPF, DKIM, DMARC and ARC, checked by Litir itself (task 6, D-140).

Every DNS answer comes through a `Resolver`, so tests run on fixed records and never touch the
network. A live lookup also tells the sender's DNS server that someone is reading their email,
so only the CLI decides whether to make one (task 11).

Results use the verdict's four values. The exact result stays in `detail`:

- SPF (pyspf, RFC 7208): pass; fail and softfail are "fail"; none and neutral are "none";
  permerror and temperror are "error".
- DKIM (dkimpy, RFC 6376): "pass" if any signature verifies; "error" if none did and at least
  one could not be checked (DNS failure, or the work limit); otherwise "fail".
- DMARC (here, RFC 7489): "pass" if SPF or DKIM passed for a domain aligned with the From domain;
  "error" if not, and a temporary SPF or DKIM failure stopped the decision.
- ARC (dkimpy, RFC 8617): the chain's validation result.

SPF needs the IP that connected to the receiving server. Only a Received header added by a
trusted receiving host can say that: anything below it was written by the sender (D-140). A hop
counts as internal only by its recorded IP address (a private range, or `trusted_networks`),
never by the HELO name, which the sender chooses.
"""

import ipaddress
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from email.utils import getaddresses, parseaddr
from typing import Protocol

import dkim
import dns.exception
import dns.resolver
import spf
from publicsuffixlist import PublicSuffixList

from litir.defang import defang
from litir.parse import ParsedEmail
from litir.signals import decode_header, normalise_domain
from litir.verdict import AuthCheck, AuthResults

DNS_TIMEOUT = 3.0  # seconds per lookup
SPF_TOTAL_TIME = 10  # seconds for the whole SPF check (RFC 7208 4.6.4 suggests at least 20)
# Each DKIM signature costs a DNS lookup and an RSA check, and the sender decides how many there
# are. Real mail carries one to three.
MAX_DKIM_SIGNATURES = 10
DKIM_TOTAL_TIME = 10.0  # seconds
_PSL = PublicSuffixList()
_SPF_LOCK = threading.Lock()  # pyspf reads its DNS function from a module global
_POLICIES = ("none", "quarantine", "reject")
_MULTIPLE = "multiple"  # more than one DMARC record: no policy, and no fallback (RFC 7489 6.6.3)
# Connections from these come from inside the receiving organisation, not from the internet.
_INTERNAL = tuple(
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
              "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")
)


class DnsTempError(Exception):
    """The lookup failed for now (timeout, no server), as opposed to "no such record"."""


class Resolver(Protocol):
    def lookup(self, name: str, qtype: str) -> list:
        """Answers for one name and type, [] when there are none.

        A and AAAA give address strings, MX gives (preference, host), PTR gives a host, TXT gives
        one list of byte strings per record. Raise DnsTempError when the lookup could not finish.
        """
        ...


@dataclass
class FixedResolver:
    """Fixed answers, for tests. A name and type it does not hold has no records."""

    records: dict[tuple[str, str], list] = field(default_factory=dict)

    def lookup(self, name: str, qtype: str) -> list:
        return list(self.records.get((name.lower().rstrip("."), qtype), []))


class LiveResolver:
    """Real DNS through dnspython, with a short timeout and no search domains."""

    def __init__(self, timeout: float = DNS_TIMEOUT) -> None:
        self._resolver = dns.resolver.Resolver()
        self._resolver.lifetime = timeout

    def lookup(self, name: str, qtype: str) -> list:
        try:
            answer = self._resolver.resolve(name, qtype, search=False)
        except (dns.exception.Timeout, dns.resolver.NoNameservers) as error:
            raise DnsTempError(type(error).__name__) from error
        except dns.exception.DNSException:
            # NXDOMAIN, no answer, or a name DNS cannot hold (a label over 63 octets, an empty
            # label): all permanent, so all "no records".
            return []
        if qtype in ("A", "AAAA"):
            return [r.address for r in answer]
        if qtype == "MX":
            return [(r.preference, r.exchange.to_text(True)) for r in answer]
        if qtype == "PTR":
            return [r.target.to_text(True) for r in answer]
        return [list(r.strings) for r in answer]  # TXT


@dataclass(frozen=True)
class Hop:
    """The Received header where mail entered the trusted receiving hosts."""

    ip: str
    helo: str | None


def check_auth(
    email: ParsedEmail,
    raw: bytes,
    resolver: Resolver,
    trusted_hosts: tuple[str, ...],
    trusted_networks: tuple[str, ...] = (),
) -> AuthResults:
    hop = trusted_hop(email, trusted_hosts, trusted_networks)
    spf_outcome = _spf(hop, _return_path(email), resolver)
    dkim_check, dkim_domains, dkim_unfinished = _dkim(raw, resolver)
    return AuthResults(
        spf=spf_outcome.check,
        dkim=dkim_check,
        dmarc=_dmarc(email, resolver, spf_outcome, dkim_domains, dkim_unfinished),
        arc=_arc(raw, resolver),
        receiver_header=_receiver_header(email, trusted_hosts),
    )


# --- The trusted hop -------------------------------------------------------------------------

_BY = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
# "from <HELO name> (<what the receiver saw>)": RFC 5321 4.4 puts the connection's address in the
# brackets after the name. The name itself is whatever the sender said, an IP included.
_FROM = re.compile(r"^from\s+([^\s()]+)\s*(?:\(([^()]*)\))?", re.IGNORECASE)
_LITERAL = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]", re.IGNORECASE)


def _is_trusted(host: str | None, trusted_hosts: tuple[str, ...]) -> bool:
    if not host:
        return False
    host = host.lower().rstrip(".")
    return any(host == t or host.endswith("." + t) for t in trusted_hosts)


def _connection_ip(tcp_info: str) -> str | None:
    """The one address in the receiver's comment; None if there is none, or more than one."""
    tcp_info = re.sub(r"\bhelo=\S+", "", tcp_info, flags=re.IGNORECASE)  # Exim: the sender's word
    candidates = _LITERAL.findall(tcp_info)
    candidates += [token.strip("()[];,") for token in _LITERAL.sub(" ", tcp_info).split()]
    found = set()
    for candidate in candidates:
        try:
            found.add(str(ipaddress.ip_address(candidate)))
        except ValueError:
            continue
    return found.pop() if len(found) == 1 else None


def trusted_hop(
    email: ParsedEmail, trusted_hosts: tuple[str, ...], trusted_networks: tuple[str, ...] = ()
) -> Hop | None:
    """Walk the Received headers from the top, the newest first.

    A header with no "from" clause is the receiver's own step. Every other header must be added
    by a trusted host, or the walk stops with no hop. Its connection address decides the rest: an
    address inside the organisation (a private range or `trusted_networks`) is an internal relay,
    so keep going; any other address is where the mail came in. A header whose address is
    missing or ambiguous gives no hop.
    """
    networks = _INTERNAL + tuple(ipaddress.ip_network(n) for n in trusted_networks)
    for value in email.header("Received"):
        text = " ".join(value.split())
        sender = _FROM.match(text)
        if not sender:
            continue
        by = _BY.search(text)
        if not by or not _is_trusted(by.group(1), trusted_hosts):
            return None
        ip = _connection_ip(sender.group(2) or "")
        if ip is None:
            return None
        if any(ipaddress.ip_address(ip) in network for network in networks):
            continue
        return Hop(ip=ip, helo=sender.group(1).rstrip("."))
    return None


# --- SPF -------------------------------------------------------------------------------------

_SPF_RESULT = {
    "pass": "pass",
    "fail": "fail",
    "softfail": "fail",
    "neutral": "none",
    "none": "none",
    "permerror": "error",
    "temperror": "error",
}


@dataclass(frozen=True)
class _SpfOutcome:
    check: AuthCheck
    domain: str  # the domain SPF evaluated, which DMARC aligns
    temporary: bool  # temperror: the answer may differ later


def _return_path(email: ParsedEmail) -> str | None:
    values = email.header("Return-Path")
    if not values:
        return None
    try:
        _, address = parseaddr(decode_header(values[0]))
    except RecursionError:  # comments nested too deep to read: treat as no Return-Path
        return None
    return address or None


def _spf_lookup(resolver: Resolver) -> Callable:
    def lookup(name, qtype, strict=True, timeout=None):  # pyspf's DNSLookup signature
        try:
            return [((name, qtype), value) for value in resolver.lookup(name, qtype)]
        except DnsTempError as error:
            raise spf.TempError(f"DNS {error}") from error

    return lookup


def _spf(hop: Hop | None, mail_from: str | None, resolver: Resolver) -> _SpfOutcome:
    if hop is None:
        check = AuthCheck(result="none", detail="no Received header from a trusted receiving host")
        return _SpfOutcome(check, "", False)
    # One check at a time: two threads swapping the global would use each other's resolver.
    with _SPF_LOCK:
        saved = spf.DNSLookup
        spf.DNSLookup = _spf_lookup(resolver)
        try:
            result, explanation = spf.check2(
                i=hop.ip, s=mail_from or "", h=hop.helo or "",
                timeout=DNS_TIMEOUT, querytime=SPF_TOTAL_TIME,
            )
        finally:
            spf.DNSLookup = saved
    # With a null Return-Path, SPF checks postmaster@HELO (RFC 7208 2.4), so DMARC aligns the HELO.
    domain = normalise_domain((mail_from or "").rpartition("@")[2] or hop.helo or "") or ""
    check = AuthCheck(
        result=_SPF_RESULT.get(result, "error"),
        detail=defang(f"{result} for {domain or 'unknown'} from {hop.ip}: {explanation}"),
    )
    return _SpfOutcome(check, domain, result == "temperror")


# --- DKIM and ARC ----------------------------------------------------------------------------


def _txt_function(resolver: Resolver, failures: list[str] | None = None) -> Callable:
    def dnsfunc(name, timeout=5):  # dkimpy's dnsfunc signature
        text = name.decode("ascii", "replace") if isinstance(name, bytes) else name
        try:
            records = resolver.lookup(text.rstrip("."), "TXT")
        except DnsTempError as error:
            # dkimpy turns a lookup error into a plain False, so note it here to report "error".
            if failures is not None:
                failures.append(str(error))
            raise dkim.DnsTimeoutError(str(error)) from error
        return b"".join(records[0]) if records else None

    return dnsfunc


def _dkim(raw: bytes, resolver: Resolver) -> tuple[AuthCheck, list[str], bool]:
    """The check, the domains that passed, and whether any signature went unchecked."""
    try:
        signer = dkim.DKIM(raw)
        signatures = [v for name, v in signer.headers if name.lower() == b"dkim-signature"]
    except Exception as error:  # noqa: BLE001 -- a message dkimpy cannot read is a result
        return AuthCheck(result="error", detail=f"unreadable: {type(error).__name__}"), [], True
    if not signatures:
        return AuthCheck(result="none", detail="no DKIM-Signature header"), [], False
    passed, notes, unfinished = [], [], False
    deadline = time.monotonic() + DKIM_TOTAL_TIME
    for index, value in enumerate(signatures):
        if index >= MAX_DKIM_SIGNATURES or time.monotonic() > deadline:
            notes.append(
                f"{len(signatures) - index} not checked: the limit is {MAX_DKIM_SIGNATURES} "
                f"signatures and {DKIM_TOTAL_TIME:.0f} seconds"
            )
            unfinished = True
            break
        domain = _signature_domain(value)
        shown = f"d={defang(domain)}" if domain else "no d="
        failures: list[str] = []
        try:
            ok = signer.verify(idx=index, dnsfunc=_txt_function(resolver, failures))
        except dkim.ValidationError as error:  # for example "body hash mismatch"
            notes.append(f"fail {shown}: {defang(str(error).split(' (')[0])}")
            continue
        except Exception as error:  # noqa: BLE001 -- a hostile signature can break dkimpy
            notes.append(f"fail {shown}: {type(error).__name__}")
            continue
        if failures:
            unfinished = True
            notes.append(f"error {shown}: DNS {failures[0]}")
        elif ok:
            passed.append(domain)
            notes.append(f"pass {shown}")
        else:
            notes.append(f"fail {shown}")
    if passed:
        result = "pass"
    elif unfinished:
        result = "error"  # a signature that was not checked might have passed
    else:
        result = "fail"
    return AuthCheck(result=result, detail="; ".join(notes)), passed, unfinished


def _signature_domain(value: bytes) -> str:
    try:
        tags = dkim.util.parse_tag_value(b"".join(value.split()))
    except Exception:  # noqa: BLE001 -- a malformed tag list has no domain to report
        return ""
    return normalise_domain(tags.get(b"d", b"").decode("ascii", "replace")) or ""


def _arc(raw: bytes, resolver: Resolver) -> AuthCheck:
    # dkimpy stops at 50 ARC sets, so an ARC chain's work is bounded there.
    try:
        cv, _, reason = dkim.arc_verify(raw, dnsfunc=_txt_function(resolver))
    except Exception as error:  # noqa: BLE001 -- a hostile ARC set can break dkimpy
        return AuthCheck(result="error", detail=f"{type(error).__name__}")
    value = cv.decode("ascii", "replace") if isinstance(cv, bytes) else str(cv)
    result = value if value in ("pass", "fail", "none") else "error"
    return AuthCheck(result=result, detail=defang(f"{value}: {reason}"))


# --- DMARC -----------------------------------------------------------------------------------


def organisational_domain(domain: str) -> str:
    """The registered domain under the public suffix list (RFC 7489 3.2)."""
    return _PSL.privatesuffix(domain) or domain


def _aligned(domain: str, from_domain: str, mode: str) -> bool:
    if mode == "s":
        return domain == from_domain
    return organisational_domain(domain) == organisational_domain(from_domain)


def _dmarc_record(domain: str, resolver: Resolver) -> dict[str, str] | str | None:
    """The record's tags; None if there is no record; _MULTIPLE if there is more than one."""
    records = [
        b"".join(parts).decode("ascii", "replace")
        for parts in resolver.lookup(f"_dmarc.{domain}", "TXT")
    ]
    records = [r for r in records if r.replace(" ", "").lower().startswith("v=dmarc1")]
    if not records:
        return None
    if len(records) > 1:
        return _MULTIPLE
    tags = {}
    for part in records[0].split(";"):
        key, _, value = part.partition("=")
        if key.strip():
            tags[key.strip().lower()] = value.strip().lower()
    return tags


def _policy(tags: dict[str, str], applied: str) -> str | None:
    """The policy that applies, or None when the record gives no usable one (RFC 7489 6.6.3)."""
    p, sp = tags.get("p"), tags.get("sp")
    if p not in _POLICIES or (sp is not None and sp not in _POLICIES):
        # An invalid p or sp counts as p=none if the record asks for reports, else no DMARC.
        return "none" if tags.get("rua") else None
    return sp if applied == "sp" and sp else p


def _dmarc(
    email: ParsedEmail,
    resolver: Resolver,
    spf_outcome: _SpfOutcome,
    dkim_domains: list[str],
    dkim_unfinished: bool,
) -> AuthCheck:
    try:
        headers = [decode_header(value) for value in email.header("From")]
        addresses = [a for _, a in getaddresses(headers) if a]
    except RecursionError:
        return AuthCheck(result="error", detail="the From header is nested too deep to read")
    if len(addresses) != 1:
        return AuthCheck(result="error", detail=f"{len(addresses)} From addresses, DMARC needs one")
    from_domain = normalise_domain(addresses[0].rpartition("@")[2])
    if not from_domain:
        return AuthCheck(result="error", detail="the From address has no domain")
    try:
        record, applied = _dmarc_record(from_domain, resolver), "p"
        if record is None:  # only no record at all falls back to the organisational domain
            org = organisational_domain(from_domain)
            if org != from_domain:
                record, applied = _dmarc_record(org, resolver), "sp"
    except DnsTempError as error:
        return AuthCheck(result="error", detail=f"DNS {error}")
    if record == _MULTIPLE:
        return AuthCheck(result="none", detail="more than one DMARC record, so no policy applies")
    if record is None:
        return AuthCheck(result="none", detail=defang(f"no DMARC record for {from_domain}"))
    policy = _policy(record, applied)
    if policy is None:
        return AuthCheck(result="none", detail="the DMARC record has no valid policy")
    via = []
    if (
        spf_outcome.check.result == "pass"
        and spf_outcome.domain
        and _aligned(spf_outcome.domain, from_domain, record.get("aspf", "r"))
    ):
        via.append("spf")
    if any(_aligned(d, from_domain, record.get("adkim", "r")) for d in dkim_domains):
        via.append("dkim")
    if via:
        return AuthCheck(result="pass", detail=defang(f"aligned via {' and '.join(via)}; p={policy}"))
    if spf_outcome.temporary or dkim_unfinished:
        return AuthCheck(
            result="error", detail=f"SPF or DKIM could not finish, so DMARC cannot decide; p={policy}"
        )
    return AuthCheck(
        result="fail", detail=defang(f"no aligned SPF or DKIM pass for {from_domain}; p={policy}")
    )


# --- The receiver's own header ---------------------------------------------------------------


def _receiver_header(email: ParsedEmail, trusted_hosts: tuple[str, ...]) -> str | None:
    """The first Authentication-Results header whose authserv-id is a trusted host."""
    for value in email.header("Authentication-Results"):
        text = " ".join(value.split())
        first = text.split(";", 1)[0].split()
        if not first:  # no authserv-id: malformed, so look at the next one
            continue
        if _is_trusted(first[0], trusted_hosts):
            return defang(text)
    return None
