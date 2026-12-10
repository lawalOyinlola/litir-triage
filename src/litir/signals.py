"""Signals: the named facts that rules test (task 5, D-138).

A rule names a field from `FIELDS`, so a typo in a rule fails when the rules load instead of
never firing. Tasks 6 to 9 add fields here. A field the email does not have is None.
"""

import re
from email.utils import parseaddr
from encodings.idna import ToASCII

import idna

from litir.defang import DOTS
from litir.parse import ParsedEmail
from litir.verdict import AuthResults

# Punycode encoding is quadratic: a 16,000-character label took 15 seconds, 1,000 took 0.06. A DNS
# name is 253 octets at most, so a longer domain cannot be real; it stays in Unicode, unconverted.
MAX_DOMAIN = 1024

FIELDS: dict[str, type] = {
    "sender.from_domain": str,  # lower case, in its ASCII (punycode) form
    # pass, fail, none or error (task 6); None when authentication was not checked.
    "auth.spf": str,
    "auth.dkim": str,
    "auth.dmarc": str,
    "auth.arc": str,
}


def extract(email: ParsedEmail, auth: AuthResults | None = None) -> dict[str, object]:
    return {
        "sender.from_domain": _from_domain(email),
        "auth.spf": auth.spf.result if auth else None,
        "auth.dkim": auth.dkim.result if auth else None,
        "auth.dmarc": auth.dmarc.result if auth else None,
        "auth.arc": auth.arc.result if auth else None,
    }


def decode_header(value: str) -> str:
    """Turn the parser's surrogate escapes ("\\udcc3\\udca1" for "á") back into the UTF-8 they were."""
    return value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def normalise_domain(domain: str) -> str | None:
    """Lower case, in punycode, with every IDNA dot as "." (shared with `auth.py`)."""
    # All four IDNA dots separate labels, so turn them into "." before anything else.
    domain = re.sub(f"[{''.join(DOTS)}]", ".", domain).strip().rstrip(".").lower()
    if not domain:
        return None
    if len(domain) > MAX_DOMAIN:
        return domain
    # A domain sent in Unicode (SMTPUTF8) is converted to punycode, so one rule catches both
    # spellings of the same lookalike. Label by label: one bad label (too long, say) must not
    # stop the others from converting, or an attacker could add one to hide a lookalike.
    return ".".join(_to_ascii(label) for label in domain.split("."))


def _from_domain(email: ParsedEmail) -> str | None:
    # The first From header. Two From headers are already a parser defect; task 7 decides
    # which one a reader sees.
    values = email.header("From")
    if not values:
        return None
    try:
        _, address = parseaddr(decode_header(values[0]))  # strict: a malformed address gives ""
    except RecursionError:
        # Comments nested about a thousand deep, "((((x))))", exhaust the stack in parseaddr.
        return None
    _, at, domain = address.rpartition("@")
    return normalise_domain(domain) if at else None


def _to_ascii(label: str) -> str:
    if label.isascii():
        return label
    # IDNA2008 with UTS #46 mapping first, as registries and mail software use it (RFC 8616):
    # "faß" stays "xn--fa-hia". Python's own codec is IDNA2003, which turns it into "fass".
    try:
        return idna.encode(label, uts46=True).decode("ascii")
    except (idna.IDNAError, UnicodeError):
        pass
    # A code point IDNA2008 refuses (a symbol, say) still gets its IDNA2003 form, so the
    # punycode rule sees it; if neither can convert it, the label stays as sent.
    try:
        return ToASCII(label).decode("ascii")
    except UnicodeError:
        return label
