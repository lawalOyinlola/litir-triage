"""SPF, DKIM, DMARC and ARC, checked by Litir itself (task 6, D-140).

Every DNS answer comes through a `Resolver`, so tests run on fixed records and never touch the
network. A live lookup also tells the sender's DNS server that someone is reading their email,
so only the CLI decides whether to make one (task 11).

Results use the verdict's four values. The exact result stays in `detail`:

- SPF (pyspf, RFC 7208): pass; fail and softfail are "fail"; none and neutral are "none";
  permerror and temperror are "error".
- DKIM (dkimpy, RFC 6376): "pass" if any signature verifies.
- DMARC (here, RFC 7489): "pass" if SPF or DKIM passed for a domain aligned with the From domain.
- ARC (dkimpy, RFC 8617): the chain's validation result.

SPF needs the IP that connected to the receiving server. Only a Received header added by a
trusted receiving host can say that: anything below it was written by the sender (D-140).
"""

import ipaddress
import re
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
from litir.verdict import AuthCheck, AuthResults

DNS_TIMEOUT = 3.0  # seconds per lookup
SPF_TOTAL_TIME = 10  # seconds for the whole SPF check (RFC 7208 4.6.4 suggests at least 20)
_PSL = PublicSuffixList()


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
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except (dns.exception.Timeout, dns.resolver.NoNameservers) as error:
            raise DnsTempError(type(error).__name__) from error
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
    email: ParsedEmail, raw: bytes, resolver: Resolver, trusted_hosts: tuple[str, ...]
) -> AuthResults:
    hop = trusted_hop(email, trusted_hosts)
    mail_from = _return_path(email)
    spf_check = _spf(hop, mail_from, resolver)
    dkim_check, dkim_domains = _dkim(raw, resolver)
    return AuthResults(
        spf=spf_check,
        dkim=dkim_check,
        dmarc=_dmarc(email, resolver, spf_check, mail_from, dkim_domains),
        arc=_arc(raw, resolver),
        receiver_header=_receiver_header(email, trusted_hosts),
    )


# --- The trusted hop -------------------------------------------------------------------------

_BY = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
_FROM = re.compile(r"^from\s+([^\s;()]+)", re.IGNORECASE)
_PAREN_HOST = re.compile(r"^from\s+\S+\s+\(([^\s()\[\]]+)", re.IGNORECASE)
_IP = re.compile(r"[\[(](?:IPv6:)?([0-9A-Fa-f:.]{3,})[\])]")


def _is_trusted(host: str | None, trusted_hosts: tuple[str, ...]) -> bool:
    if not host:
        return False
    host = host.lower().rstrip(".")
    return any(host == t or host.endswith("." + t) for t in trusted_hosts)


def trusted_hop(email: ParsedEmail, trusted_hosts: tuple[str, ...]) -> Hop | None:
    """Walk the Received headers from the top, the newest first.

    Headers with no "from" clause are the receiver's own steps. A header added by a trusted
    host, from a trusted host, is an internal hop: keep going. The first header added by a
    trusted host from an untrusted one is where the mail came in. A header added by an untrusted
    host before that point means the chain cannot be trusted, so there is no hop.
    """
    for value in email.header("Received"):
        text = " ".join(value.split())
        sender = _FROM.search(text)
        if not sender:
            continue
        by = _BY.search(text)
        if not by or not _is_trusted(by.group(1), trusted_hosts):
            return None
        head = text[: by.start()]
        helo = sender.group(1).rstrip(".")
        rdns = _PAREN_HOST.search(head)
        if _is_trusted(helo, trusted_hosts) or (rdns and _is_trusted(rdns.group(1), trusted_hosts)):
            continue
        for candidate in _IP.findall(head):
            try:
                return Hop(ip=str(ipaddress.ip_address(candidate)), helo=helo)
            except ValueError:
                continue
        return None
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


def _return_path(email: ParsedEmail) -> str | None:
    values = email.header("Return-Path")
    if not values:
        return None
    _, address = parseaddr(values[0])
    return address or None


def _spf_lookup(resolver: Resolver) -> Callable:
    def lookup(name, qtype, strict=True, timeout=None):  # pyspf's DNSLookup signature
        try:
            return [((name, qtype), value) for value in resolver.lookup(name, qtype)]
        except DnsTempError as error:
            raise spf.TempError(f"DNS {error}") from error

    return lookup


def _spf(hop: Hop | None, mail_from: str | None, resolver: Resolver) -> AuthCheck:
    if hop is None:
        return AuthCheck(result="none", detail="no Received header from a trusted receiving host")
    # pyspf reads its DNS function from a module global; swap it in for this one check only.
    saved = spf.DNSLookup
    spf.DNSLookup = _spf_lookup(resolver)
    try:
        result, explanation = spf.check2(
            i=hop.ip, s=mail_from or "", h=hop.helo or "", timeout=DNS_TIMEOUT, querytime=SPF_TOTAL_TIME
        )
    finally:
        spf.DNSLookup = saved
    domain = (mail_from or "").rpartition("@")[2] or hop.helo or "unknown"
    return AuthCheck(
        result=_SPF_RESULT.get(result, "error"),
        detail=defang(f"{result} for {domain} from {hop.ip}: {explanation}"),
    )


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


def _dkim(raw: bytes, resolver: Resolver) -> tuple[AuthCheck, list[str]]:
    try:
        signer = dkim.DKIM(raw)
        signatures = [v for name, v in signer.headers if name.lower() == b"dkim-signature"]
    except Exception as error:  # noqa: BLE001 -- a message dkimpy cannot read is a result
        return AuthCheck(result="error", detail=f"unreadable: {type(error).__name__}"), []
    if not signatures:
        return AuthCheck(result="none", detail="no DKIM-Signature header"), []
    passed, notes, errors = [], [], 0
    for index, value in enumerate(signatures):
        domain = _signature_domain(value)
        shown = f"d={defang(domain)}" if domain else "no d="
        failures: list[str] = []
        try:
            ok = signer.verify(idx=index, dnsfunc=_txt_function(resolver, failures))
        except dkim.ValidationError as error:  # for example "body hash mismatch"
            notes.append(f"fail {shown}: {str(error).split(' (')[0]}")
            continue
        except Exception as error:  # noqa: BLE001 -- a hostile signature can break dkimpy
            notes.append(f"fail {shown}: {type(error).__name__}")
            continue
        if failures:
            errors += 1
            notes.append(f"error {shown}: DNS {failures[0]}")
        elif ok:
            passed.append(domain)
            notes.append(f"pass {shown}")
        else:
            notes.append(f"fail {shown}")
    if passed:
        result = "pass"
    elif errors == len(signatures):
        result = "error"
    else:
        result = "fail"
    return AuthCheck(result=result, detail="; ".join(notes)), passed


def _signature_domain(value: bytes) -> str:
    try:
        tags = dkim.util.parse_tag_value(b"".join(value.split()))
    except Exception:  # noqa: BLE001 -- a malformed tag list has no domain to report
        return ""
    return tags.get(b"d", b"").decode("ascii", "replace").lower()


def _arc(raw: bytes, resolver: Resolver) -> AuthCheck:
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


def _dmarc_record(domain: str, resolver: Resolver) -> dict[str, str] | None:
    records = [
        b"".join(parts).decode("ascii", "replace")
        for parts in resolver.lookup(f"_dmarc.{domain}", "TXT")
    ]
    records = [r for r in records if r.replace(" ", "").lower().startswith("v=dmarc1")]
    if len(records) != 1:  # none, or more than one: no policy (RFC 7489 6.6.3)
        return None
    tags = {}
    for part in records[0].split(";"):
        key, _, value = part.partition("=")
        if key.strip():
            tags[key.strip().lower()] = value.strip()
    return tags


def _dmarc(
    email: ParsedEmail,
    resolver: Resolver,
    spf_check: AuthCheck,
    mail_from: str | None,
    dkim_domains: list[str],
) -> AuthCheck:
    addresses = [a for _, a in getaddresses(email.header("From")) if a]
    if len(addresses) != 1:
        return AuthCheck(result="error", detail=f"{len(addresses)} From addresses, DMARC needs one")
    from_domain = addresses[0].rpartition("@")[2].lower().rstrip(".")
    if not from_domain:
        return AuthCheck(result="error", detail="the From address has no domain")
    try:
        record = _dmarc_record(from_domain, resolver)
        org = organisational_domain(from_domain)
        policy_key = "p"
        if record is None and org != from_domain:
            record = _dmarc_record(org, resolver)
            policy_key = "sp"
    except DnsTempError as error:
        return AuthCheck(result="error", detail=f"DNS {error}")
    if record is None:
        return AuthCheck(result="none", detail=defang(f"no DMARC record for {from_domain}"))
    policy = record.get(policy_key) or record.get("p", "none")
    spf_domain = (mail_from or "").rpartition("@")[2].lower()
    via = []
    if spf_check.result == "pass" and spf_domain and _aligned(spf_domain, from_domain, record.get("aspf", "r")):
        via.append("spf")
    if any(_aligned(d, from_domain, record.get("adkim", "r")) for d in dkim_domains):
        via.append("dkim")
    if via:
        return AuthCheck(result="pass", detail=defang(f"aligned via {' and '.join(via)}; p={policy}"))
    return AuthCheck(
        result="fail", detail=defang(f"no aligned SPF or DKIM pass for {from_domain}; p={policy}")
    )


# --- The receiver's own header ---------------------------------------------------------------


def _receiver_header(email: ParsedEmail, trusted_hosts: tuple[str, ...]) -> str | None:
    """The first Authentication-Results header whose authserv-id is a trusted host."""
    for value in email.header("Authentication-Results"):
        text = " ".join(value.split())
        authserv_id = text.split(";", 1)[0].split()[0] if text else ""
        if _is_trusted(authserv_id, trusted_hosts):
            return defang(text)
    return None
