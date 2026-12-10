"""Sender checks: header mismatches, display-name impersonation and lookalike domains (task 7).

All of them read the watchlist, `rules/watchlist.yml` (D-141): the brands to protect and every
domain each one sends from.

- Lookalike: the From domain is not a brand's, but its name looks like one. Three ways count:
  the same skeleton (UTS #39: "paypa1" and "pаypal" with a Cyrillic а both become "paypal"),
  one edit away for names of five letters or more, or the brand's name as a whole hyphenated part
  ("deliver-fedex"). The skeleton drops accents too, so "robínhood" matches "robinhood".
- Display name: it names a brand as a whole word while the From domain is not that brand's, or it
  holds an email address that is not the From address.
- Mismatches: the Reply-To or Return-Path organisational domain is not the From one.
"""

import itertools
import re
import unicodedata
from email.header import decode_header as decode_words
from email.header import make_header
from email.utils import getaddresses, parseaddr
from functools import cache
from importlib.resources import files
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, StrictStr, field_validator
from rapidfuzz.distance import OSA

from litir.defang import defang
from litir.domains import (
    decode_header,
    normalise_domain,
    organisational_domain,
    registrable_label,
    to_unicode,
)
from litir.parse import ParsedEmail
from litir.safeyaml import read_yaml
from litir.verdict import SenderSignals

MIN_LENGTH = 3  # a one- or two-letter name ("x" of x.com) matches too much to compare at all
MIN_EDIT_LENGTH = 5  # one edit away from a shorter name hits too many real words
MIN_TOKEN_LENGTH = 4  # a brand as one hyphenated part: "fedex" yes, "x" no
# RFC 2047 encoded words, and runs of them: only whitespace between two words, which decoding drops.
_ENCODED_RUN = re.compile(r"=\?[^?\s]+\?[bBqQ]\?[^?\s]*\?=(?:\s+=\?[^?\s]+\?[bBqQ]\?[^?\s]*\?=)*")
# An addr-spec inside a display name: "ceo@example.com" <x@example.org>. The name is cut into
# tokens at these separators first, and each candidate is checked whole: a search over the full
# name retried from every character, which took quadratic time on a long name without an "@".
_SEPARATORS = re.compile(r"[\s<>()\[\]\"',;:]+")
_ADDRESS = re.compile(r"[^@]+@[^@]+\.[^@]+")
# Default_Ignorable_Code_Point (Unicode 18.0, DerivedCoreProperties.txt): invisible characters
# such as a zero-width space. Python's re has no Unicode property classes, so the ranges are here.
_IGNORABLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8\U0001bca0-\U0001bca3"
    "\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)


class Brand(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    name: StrictStr = Field(min_length=3)
    domains: list[StrictStr] = Field(min_length=1)

    @field_validator("domains")
    @classmethod
    def _normalised(cls, domains: list[str]) -> list[str]:
        out = [normalise_domain(d) or "" for d in domains]
        if any("." not in d for d in out):
            raise ValueError("each domain needs a dot, such as example.com")
        return out


class Watchlist(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    brands: list[Brand] = Field(min_length=1)


def load_watchlist(path: Path) -> tuple[Brand, ...]:
    return tuple(Watchlist.model_validate(read_yaml(path)).brands)


# --- Skeletons (UTS #39) ---------------------------------------------------------------------


@cache
def _confusables() -> dict[str, str]:
    table = {}
    text = files("litir.data").joinpath("confusables.txt").read_text(encoding="utf-8")
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        source, target, _ = (part.strip() for part in line.split(";", 2))
        table[chr(int(source, 16))] = "".join(chr(int(c, 16)) for c in target.split())
    return table


def skeleton(text: str) -> str:
    """What `text` looks like: UTS #39's skeleton, without accents and without case."""
    # Case folding can make a new source ("M" folds to "m", which maps to "rn"), and a mapping
    # can make a new accent, so repeat the pass until nothing changes. Three passes settle
    # every code point in the 18.0.0 table; the fourth is a margin.
    for _ in range(4):
        done = _skeleton_pass(text)
        if done == text:
            break
        text = done
    return text


def _skeleton_pass(text: str) -> str:
    table = _confusables()
    # Invisible characters go before the lookup: "Pay\u200bPal" must read as "PayPal".
    text = _IGNORABLE.sub("", unicodedata.normalize("NFD", text))
    text = unicodedata.normalize("NFD", "".join(table.get(c, c) for c in text))
    return "".join(c for c in text if not unicodedata.combining(c)).casefold()


# --- The checks ------------------------------------------------------------------------------


def _is_brand_domain(domain: str, brand: Brand) -> bool:
    return any(domain == d or domain.endswith("." + d) for d in brand.domains)


def lookalike_of(domain: str | None, watchlist: tuple[Brand, ...]) -> str | None:
    """The watchlist domain that `domain` imitates, or None."""
    if not domain or any(_is_brand_domain(domain, b) for b in watchlist):
        return None
    label = skeleton(to_unicode(registrable_label(domain)))
    tokens = label.split("-")
    for brand in watchlist:
        for real in brand.domains:
            name = to_unicode(registrable_label(real))
            target = skeleton(name)
            # Lengths of the name as written: the skeleton of "acme" is "acrne", five letters.
            if len(name) < MIN_LENGTH:
                continue
            if (
                label == target
                or (len(name) >= MIN_EDIT_LENGTH and OSA.distance(label, target) == 1)
                or (len(name) >= MIN_TOKEN_LENGTH and len(tokens) > 1 and target in tokens)
            ):
                return real
    return None


def impersonated_brand(
    display_name: str, from_domain: str | None, watchlist: tuple[Brand, ...]
) -> str | None:
    """The brand the display name names as a whole word, when the From domain is not its own."""
    shown = _forms(display_name)
    for brand in watchlist:
        if from_domain and _is_brand_domain(from_domain, brand):
            continue
        for name in _forms(brand.name):
            if any(re.search(rf"(?<!\w){re.escape(name)}(?!\w)", words) for words in shown):
                return brand.name
    return None


def _forms(text: str) -> set[str]:
    """The skeleton as written and in lower case, words only. A skeleton keeps some case: a
    capital I looks like l, so "PayPaI" needs the first form and "MICROSOFT" the second."""
    return {" ".join(re.findall(r"\w+", skeleton(t))) for t in (text, text.casefold())}


def _addresses_in(text: str) -> list[str]:
    """Each address written in `text`, found in one pass over its tokens."""
    found = []
    for token in _SEPARATORS.split(text):
        parts = token.split("@")
        # "a@b@c.d" holds "b@c.d", so pair each "@" with the parts on both sides.
        for left, right in itertools.pairwise(parts):
            if _ADDRESS.fullmatch(f"{left}@{right}"):
                found.append(f"{left}@{right}")
    return found


def _comparable(address: str) -> str:
    """One spelling per address: the local part in lower case, the domain normalised (IDNA)."""
    local, at, domain = address.rpartition("@")
    return f"{local.lower()}@{normalise_domain(domain) or ''}" if at else address.lower()


def _domain_of(address: str) -> str | None:
    _, at, domain = address.rpartition("@")
    return normalise_domain(domain) if at else None


def _differs(addresses: list[str], from_domain: str | None) -> bool | None:
    """Whether any address's organisational domain is not the From one; None with no address."""
    domains = [d for d in (_domain_of(a) for a in addresses) if d]
    if not domains or not from_domain:
        return None
    org = organisational_domain(from_domain)
    return any(organisational_domain(d) != org for d in domains)


def _unwrap(value: str) -> str:
    """The header with each encoded display name ("=?UTF-8?B?...?=") decoded into a quoted string.

    The parser keeps headers as sent, and parseaddr does not decode RFC 2047. Left encoded, a
    brand in base64 is hidden, and an "@" inside a word stops parseaddr from finding the address.
    Quoting keeps a decoded comma or "@" inside the name. Text inside "<...>" is left alone: an
    encoded word is never part of an address (RFC 2047 section 5).
    """

    def quoted(match: re.Match) -> str:
        try:
            text = str(make_header(decode_words(match.group(0))))
        except Exception:  # noqa: BLE001 -- an unknown charset or bad base64 stays as sent
            return match.group(0)
        return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'

    parts = re.split(r"(<[^<>]*>)", value)  # odd items are the "<...>" addresses
    return "".join(p if i % 2 else _ENCODED_RUN.sub(quoted, p) for i, p in enumerate(parts))


def _read(email: ParsedEmail, name: str) -> list[tuple[str, str]]:
    try:
        values = [_unwrap(decode_header(v)) for v in email.header(name)]
        return [p for p in getaddresses(values) if p[1]]
    except RecursionError:  # comments nested too deep to read
        return []


def _from(email: ParsedEmail) -> tuple[str, str]:
    values = email.header("From")
    if not values:
        return "", ""
    try:
        return parseaddr(_unwrap(decode_header(values[0])))
    except RecursionError:
        return "", ""


def _return_path(email: ParsedEmail) -> str | None:
    values = email.header("Return-Path")
    if not values:
        return None
    try:
        return parseaddr(decode_header(values[0]))[1] or None  # "<>" bounces have no domain
    except RecursionError:
        return None


def check(email: ParsedEmail, watchlist: tuple[Brand, ...]) -> dict[str, object]:
    """The sender facts, unfanged, for the signals and for `sender_signals`."""
    display_name, address = _from(email)
    from_domain = _domain_of(address)
    reply_to = [a for _, a in _read(email, "Reply-To")]
    return_path = _return_path(email)
    in_name = [_comparable(a) for a in _addresses_in(display_name)]
    return {
        "address": address or None,
        "display_name": display_name or None,
        "from_domain": from_domain,
        "reply_to": reply_to[0] if reply_to else None,
        "return_path": return_path,
        "reply_to_differs": _differs(reply_to, from_domain),
        "return_path_differs": _differs([return_path] if return_path else [], from_domain),
        "name_address_differs": (
            any(a != _comparable(address) for a in in_name) if in_name and address else None
        ),
        "impersonated_brand": impersonated_brand(display_name, from_domain, watchlist)
        if display_name
        else None,
        "lookalike_of": lookalike_of(from_domain, watchlist),
    }


def sender_signals(
    email: ParsedEmail, watchlist: tuple[Brand, ...], domain_age_days: int | None = None
) -> SenderSignals:
    """The verdict's sender section, every value defanged (the display name too, D-142)."""
    facts = check(email, watchlist)
    mismatches = [
        text
        for key, text in (
            ("reply_to_differs", "Reply-To domain differs from the From domain"),
            ("return_path_differs", "Return-Path domain differs from the From domain"),
            ("name_address_differs", "the display name holds a different address"),
        )
        if facts[key]
    ]
    if facts["impersonated_brand"]:
        mismatches.append(f"the display name names {facts['impersonated_brand']}, not its domain")

    def shown(value: object) -> str | None:
        return defang(value) if isinstance(value, str) else None

    return SenderSignals(
        from_address=shown(facts["address"]),
        display_name=shown(facts["display_name"]),
        reply_to=shown(facts["reply_to"]),
        return_path=shown(facts["return_path"]),
        mismatches=tuple(defang(m) for m in mismatches),  # a brand name can hold a dot
        lookalike_of=shown(facts["lookalike_of"]),
        domain_age_days=domain_age_days,
    )
