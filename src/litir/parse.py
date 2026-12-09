"""Read a raw email into headers, bodies and attachments (task 3, D-132).

Every email here is hostile. The parser never renders, runs or follows anything: it splits the
bytes into parts and records what was wrong with them. Malformed input is evidence, so a defect
is kept for the rules instead of stopping the analysis. Three hard limits stop a crafted email
from exhausting the analyzer; an email that hits one is marked "not parsed" and keeps only its
headers.
"""

import hashlib
import re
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

    # The other two limits must also hold before the tree is built, not only after: a 68 KB email
    # nested 1,000 levels deep raises RecursionError inside the standard library, and 200,000
    # tiny parts in 2 MB take seconds to build. The pre-scan is a cheap upper bound on both.
    limit = _prescan(raw, max_parts)
    msg = None
    if limit is None:
        try:
            msg = BytesParser(policy=policy.default).parsebytes(raw)
        except RecursionError:  # a backstop: the pre-scan should make this unreachable
            limit = "depth"
    if msg is None:
        msg = BytesParser(policy=policy.default).parsebytes(raw, headersonly=True)
    result.headers = [(name, str(value)) for name, value in msg.raw_items()]
    _header_defects(msg, result.defects, "header")
    if limit is not None:
        result.parsed, result.limit_hit = False, limit
        return result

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


# A container is a part that holds other parts: multipart/* or message/*. The match is on raw
# lines, so a body line that only looks like a header also counts. That can only make the
# estimate larger, which fails safe.
_CONTAINER = re.compile(rb"(?im)^content-type:\s*(?:multipart|message)/")
_BOUNDARY = re.compile(rb'(?i)\bboundary\s*=\s*(?:"([^"\r\n]+)"|([^\s;]+))')


def _prescan(raw: bytes, max_parts: int) -> str | None:
    """Return "parts" when the raw bytes can hold more parts than the limit allows.

    Only containers make the parser recurse, so at most `max_parts` containers also bounds the
    nesting depth the parser can reach. The exact depth is checked in the walk.
    """
    if len(_CONTAINER.findall(raw)) > max_parts:
        return "parts"
    boundaries = {m.group(1) or m.group(2) for m in _BOUNDARY.finditer(raw)}
    if not boundaries:
        return None
    if len(boundaries) > max_parts:
        return "parts"
    # Each part of a multipart starts on a line that is exactly "--boundary" (plus optional spaces,
    # as the standard library accepts); "--boundary--" closes it. Anchoring to the line end stops a
    # short boundary such as "d1" from counting the lines of "d10".
    delimiter = re.compile(
        rb"(?m)^--(?:" + b"|".join(re.escape(b) for b in boundaries) + rb")[ \t]*\r?$"
    )
    if len(delimiter.findall(raw)) + 1 > max_parts:   # + 1 for the message itself
        return "parts"
    return None


def _header_defects(msg: EmailMessage, defects: list[str], label: str) -> None:
    for name in dict.fromkeys(msg):  # once per name: get_all already returns every repeat
        try:
            for value in msg.get_all(name, []):
                defects.extend(f"{label} {name}: {type(d).__name__}" for d in getattr(value, "defects", ()))
        except Exception as err:  # noqa: BLE001 -- any failure to decode a hostile header is evidence
            defects.append(f"{label} {name}: undecodable ({type(err).__name__})")


def _walk(part: EmailMessage, depth: int, out: ParsedEmail, count: list[int],
          max_depth: int, max_parts: int) -> None:
    count[0] += 1
    number = count[0]
    if number > max_parts:
        raise _LimitHit("parts")
    if depth > max_depth:
        raise _LimitHit("depth")
    if depth > 0:
        # A part's own headers, and the headers of an email attached inside this one. The outer
        # email's headers are read once, in parse().
        _header_defects(part, out.defects, f"part {number} header")

    ctype = part.get_content_type()
    # is_multipart() means the parser really found child parts. A multipart/* type with no
    # usable boundary is not multipart here: its body is kept below as an opaque part.
    if part.is_multipart():
        _part_defects(part, number, out)
        # multipart/*: the parts; message/rfc822 and the other message/* types: a whole email
        # inside this one. Either way the children count against the same limits.
        for sub in part.get_payload():
            _walk(sub, depth + 1, out, count, max_depth, max_parts)
        filename = _filename(part, number, out)
        if ctype.startswith("message/") and (part.get_content_disposition() == "attachment" or filename):
            # An attached email is also an attachment. Its bytes are written out again by the
            # library, so they can differ from the bytes that were sent (and so can their hash).
            # The walk above has already checked the limits, so this cannot recurse without end.
            try:
                payload = part.get_payload(0).as_bytes()
            except Exception as err:  # noqa: BLE001 -- a hostile message can fail to serialise
                out.defects.append(f"part {number}: attached email not serialisable ({type(err).__name__})")
                payload = b""
            out.attachments.append(Attachment(filename, ctype, payload))
        return

    payload = part.get_payload(decode=True) or b""   # bytes after base64 or quoted-printable
    _part_defects(part, number, out)   # after decoding: a bad base64 body adds its defect then
    filename = _filename(part, number, out)
    if part.get_content_disposition() == "attachment" or filename:
        out.attachments.append(Attachment(filename, ctype, payload))
    elif ctype == "text/plain":
        out.text.append(_decode(part, payload, out.defects))
    elif ctype == "text/html":
        out.html.append(_decode(part, payload, out.defects))   # kept as text, never rendered
    else:
        out.attachments.append(Attachment(None, ctype, payload))


def _part_defects(part: EmailMessage, number: int, out: ParsedEmail) -> None:
    out.defects.extend(f"part {number}: {type(d).__name__}" for d in part.defects)


def _filename(part: EmailMessage, number: int, out: ParsedEmail) -> str | None:
    try:
        return part.get_filename()
    except Exception as err:  # noqa: BLE001 -- a filename that breaks decoding is evidence
        out.defects.append(f"part {number}: undecodable filename ({type(err).__name__})")
        return "(undecodable)"


def _decode(part: EmailMessage, payload: bytes, defects: list[str]) -> str:
    charset = part.get_content_charset() or "utf-8"
    try:
        # "replace" turns bytes that do not fit the charset into U+FFFD instead of raising.
        return payload.decode(charset, errors="replace")
    except LookupError:
        # An unknown name, or a codec that is not a text encoding, such as "base64" or "zlib".
        defects.append(f"unknown charset {charset!r}")
    except Exception as err:  # noqa: BLE001 -- a codec that fails even with "replace"
        defects.append(f"charset {charset!r} failed ({type(err).__name__})")
    return payload.decode("utf-8", errors="replace")
