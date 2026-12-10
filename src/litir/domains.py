"""Domain names in one form, so every check compares like with like (shared by tasks 6 and 7).

A domain is lower case and in its ASCII form (punycode), with every IDNA dot as ".". The
organisational domain comes from the public suffix list (RFC 7489 3.2).
"""

import re
from encodings.idna import ToASCII

import idna
from publicsuffixlist import PublicSuffixList

from litir.defang import DOTS

# Punycode encoding is quadratic: a 16,000-character label took 15 seconds, 1,000 took 0.06. A DNS
# name is 253 octets at most, so a longer domain cannot be real; it stays in Unicode, unconverted.
MAX_DOMAIN = 1024

_PSL = PublicSuffixList()


def decode_header(value: str) -> str:
    """Turn the parser's surrogate escapes ("\\udcc3\\udca1" for "á") back into the UTF-8 they were."""
    return value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def normalise_domain(domain: str) -> str | None:
    """Lower case, in punycode, with every IDNA dot as "."."""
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


def organisational_domain(domain: str) -> str:
    """The registered domain under the public suffix list (RFC 7489 3.2)."""
    return _PSL.privatesuffix(domain) or domain


def registrable_label(domain: str) -> str:
    """The label just left of the public suffix: "paypal" in "mail.paypal.co.uk"."""
    org = organisational_domain(domain)
    suffix = _PSL.publicsuffix(org) or ""
    label = org[: -len(suffix) - 1] if suffix and org.endswith("." + suffix) else org
    return label.rsplit(".", 1)[-1]


def to_unicode(domain: str) -> str:
    """The Unicode form of each punycode label, for the eye and for look-alike checks."""
    if len(domain) > MAX_DOMAIN:
        return domain
    return ".".join(_to_unicode(label) for label in domain.split("."))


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


def _to_unicode(label: str) -> str:
    if not label.startswith("xn--"):
        return label
    try:
        return label.encode("ascii")[4:].decode("punycode")
    except UnicodeError:
        return label
