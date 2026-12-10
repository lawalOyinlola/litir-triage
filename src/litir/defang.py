"""Make a URL, domain or address safe to print (the minimal form; task 8 extends it).

Every dot, `@` and `://` goes into brackets, a live scheme loses its colon, and so does every
colon of a standalone IPv6 address ("2001[:]db8[:][:]1", as CyberChef writes it), so the result
passes the `Defanged` check in `verdict.py`: no chat app, terminal or browser turns it back into
a link. The check uses the same `DOTS` and `LIVE_SCHEME` as this module, so the two cannot drift.
"""

import ipaddress
import re

DOTS = (".", "。", "．", "｡")  # the four dots IDNA treats as label separators (RFC 3490)
# A browser opens "https:host" with no slashes, in any letter case. "hxxps" does not match.
LIVE_SCHEME = re.compile(
    r"(?<![a-z0-9+.-])(?:https?|ftps?|wss?|file|javascript|vbscript|data|mailto):", re.IGNORECASE
)
URL_NOISE = re.compile(r"[\t\n\r]")  # a browser drops these inside a URL ("ht\ttps:")
# A run of hex digits, colons and dots with a colon in it, not inside a longer word.
_IPV6_RUN = re.compile(r"(?<![0-9a-z:.])(?:IPv6:)?([0-9a-f.]*:[0-9a-f:.]*)(?![0-9a-z:.])", re.IGNORECASE)


def raw_ipv6(text: str) -> list[tuple[int, int]]:
    """Where `text` holds an IPv6 address with live colons, as (start, end) pairs.

    An address in square brackets, "[2001:db8::1]" or "[IPv6:2001:db8::1]", is skipped: that is
    the host of a URL whose scheme is already defanged, or a mail server's address literal.
    """
    found = []
    for match in _IPV6_RUN.finditer(text):
        # One-character slices: slicing to the end of the text here made long text quadratic.
        enclosed = (
            text[match.start() - 1 : match.start()] == "["
            and text[match.end() : match.end() + 1] == "]"
        )
        try:
            ipaddress.IPv6Address(match.group(1))
        except ValueError:
            continue
        if not enclosed:
            found.append(match.span(1))
    return found


def _bracket_ipv6(value: str) -> str:
    """Every IPv6 colon in brackets, built in one join so many addresses cost linear time."""
    parts, last = [], 0
    for start, end in raw_ipv6(value):
        parts += [value[last:start], value[start:end].replace(":", "[:]")]
        last = end
    return "".join(parts) + value[last:]


def defang(value: str) -> str:
    value = URL_NOISE.sub("", value)
    value = _bracket_ipv6(value)  # first, before the dots of "::ffff:192.0.2.1" change
    value = re.sub(r"\[[。．｡]\]", "[.]", value)  # one marker form for every dot
    # Only bare characters: an already defanged value comes back unchanged.
    value = re.sub(r"(?<!\[)://|://(?!\])", "[://]", value)  # skip only a whole "[://]"
    value = re.sub(r"(?<!\[)@|@(?!\])", "[@]", value)  # skip only a whole "[@]"
    dot = f"[{''.join(DOTS)}]"
    value = re.sub(rf"(?<!\[){dot}|{dot}(?!\])", "[.]", value)
    value = LIVE_SCHEME.sub(lambda match: match.group(0)[:-1] + "[:]", value)
    value = re.sub(r"(?i)(?<![a-z0-9+.-])(h)tt(ps?)(?=\[:)", r"\1xx\2", value)
    # Again, last: a dot before an address hid it ("x.::1"), and its "[.]" marker exposes it.
    return _bracket_ipv6(value)
