"""Read a raw email into headers, bodies and attachments (task 3, D-132).

Every email here is hostile. The parser never renders, runs or follows anything: it splits the
bytes into parts and records what was wrong with them. Malformed input is evidence, so a defect
is kept for the rules instead of stopping the analysis. Three hard limits stop a crafted email
from exhausting the analyzer; an email that hits one is marked "not parsed" and keeps only its
headers.
"""

import codecs
import hashlib
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser

MAX_BYTES = 25 * 1024 * 1024  # about 8 times the largest email in the corpus (2.9 MB)
MAX_DEPTH = 10                # messages inside messages
MAX_PARTS = 200               # MIME parts in total


class _LimitHit(Exception):
    """Raised inside the walk; never leaves this module."""


@dataclass(frozen=True)
class Attachment:
    filename: str | None
    content_type: str
    payload: bytes


@dataclass
class ParsedEmail:
    sha256: str                                   # identity of the exact bytes
    size: int
    headers: list[tuple[str, str]] = field(default_factory=list)   # in order, as sent
    text: list[str] = field(default_factory=list)
    html: list[str] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    defects: list[str] = field(default_factory=list)
    parsed: bool = True
    limit_hit: str | None = None                  # "size", "depth" or "parts"

    def header(self, name: str) -> list[str]:
        """Every value of a header, in order. Headers can repeat, and attackers repeat them."""
        return [value for key, value in self.headers if key.lower() == name.lower()]


def parse(raw: bytes, *, max_bytes: int = MAX_BYTES, max_depth: int = MAX_DEPTH,
          max_parts: int = MAX_PARTS) -> ParsedEmail:
    result = ParsedEmail(sha256=hashlib.sha256(raw).hexdigest(), size=len(raw))

    # The size check comes first: the standard library builds the whole message tree in memory
    # before anything else here runs, so this is the limit that bounds parsing itself.
    if len(raw) > max_bytes:
        result.parsed, result.limit_hit = False, "size"
        return result

    msg = BytesParser(policy=policy.default).parsebytes(raw)
    result.headers = [(name, str(value)) for name, value in msg.raw_items()]
    _header_defects(msg, result.defects)

    found = ParsedEmail(sha256=result.sha256, size=result.size)
    try:
        _walk(msg, 0, found, [0], max_depth, max_parts)
    except _LimitHit as hit:
        # Keep no body at all. A half-read email would look like a complete one with less in
        # it, and the rules would score the missing half as clean.
        result.parsed, result.limit_hit = False, str(hit)
        return result

    result.text, result.html = found.text, found.html
    result.attachments, result.defects = found.attachments, result.defects + found.defects
    return result


def _header_defects(msg: EmailMessage, defects: list[str]) -> None:
    for name in dict.fromkeys(msg):  # once per name: get_all already returns every repeat
        try:
            for value in msg.get_all(name, []):
                defects.extend(f"header {name}: {type(d).__name__}" for d in getattr(value, "defects", ()))
        except Exception as err:  # noqa: BLE001 -- any failure to decode a hostile header is evidence
            defects.append(f"header {name}: undecodable ({type(err).__name__})")


def _walk(part: EmailMessage, depth: int, out: ParsedEmail, count: list[int],
          max_depth: int, max_parts: int) -> None:
    count[0] += 1
    if count[0] > max_parts:
        raise _LimitHit("parts")
    if depth > max_depth:
        raise _LimitHit("depth")
    out.defects.extend(f"part {count[0]}: {type(d).__name__}" for d in part.defects)

    ctype = part.get_content_type()
    if part.get_content_maintype() == "multipart":
        for sub in part.iter_parts():
            _walk(sub, depth + 1, out, count, max_depth, max_parts)
        return
    if part.is_multipart():
        # message/rfc822 and the other message/* types: a whole email inside this one. Its
        # parts count against the same limits.
        for sub in part.get_payload():
            _walk(sub, depth + 1, out, count, max_depth, max_parts)
        return

    payload = part.get_payload(decode=True) or b""   # bytes after base64 or quoted-printable
    try:
        filename = part.get_filename()
    except Exception as err:  # noqa: BLE001 -- same: a filename that breaks decoding is evidence
        out.defects.append(f"part {count[0]}: undecodable filename ({type(err).__name__})")
        filename = "(undecodable)"
    if part.get_content_disposition() == "attachment" or filename:
        out.attachments.append(Attachment(filename, ctype, payload))
    elif ctype == "text/plain":
        out.text.append(_decode(part, payload, out.defects))
    elif ctype == "text/html":
        out.html.append(_decode(part, payload, out.defects))   # kept as text, never rendered
    else:
        out.attachments.append(Attachment(None, ctype, payload))


def _decode(part: EmailMessage, payload: bytes, defects: list[str]) -> str:
    charset = part.get_content_charset() or "utf-8"
    try:
        codecs.lookup(charset)
    except LookupError:
        defects.append(f"unknown charset {charset!r}")
        charset = "utf-8"
    # "replace" turns bytes that do not fit the charset into U+FFFD instead of raising.
    return payload.decode(charset, errors="replace")
