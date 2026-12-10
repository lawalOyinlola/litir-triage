"""Make a URL, domain or address safe to print (the minimal form; task 8 extends it).

Every dot, `@` and `://` goes into brackets, and a live scheme loses its colon, so the result
passes the `Defanged` check in `verdict.py`: no chat app, terminal or browser turns it back into
a link. The check uses the same `DOTS` and `LIVE_SCHEME` as this module, so the two cannot drift.
"""

import re

DOTS = (".", "。", "．", "｡")  # the four dots IDNA treats as label separators (RFC 3490)
# A browser opens "https:host" with no slashes, in any letter case. "hxxps" does not match.
LIVE_SCHEME = re.compile(
    r"(?<![a-z0-9+.-])(?:https?|ftps?|wss?|file|javascript|vbscript|data|mailto):", re.IGNORECASE
)
URL_NOISE = re.compile(r"[\t\n\r]")  # a browser drops these inside a URL ("ht\ttps:")


def defang(value: str) -> str:
    value = URL_NOISE.sub("", value)
    value = re.sub(r"\[[。．｡]\]", "[.]", value)  # one marker form for every dot
    # Only bare characters: an already defanged value comes back unchanged.
    value = re.sub(r"(?<!\[)://|://(?!\])", "[://]", value)  # skip only a whole "[://]"
    value = re.sub(r"(?<!\[)@|@(?!\])", "[@]", value)  # skip only a whole "[@]"
    dot = f"[{''.join(DOTS)}]"
    value = re.sub(rf"(?<!\[){dot}|{dot}(?!\])", "[.]", value)
    value = LIVE_SCHEME.sub(lambda match: match.group(0)[:-1] + "[:]", value)
    return re.sub(r"(?i)(?<![a-z0-9+.-])(h)tt(ps?)(?=\[:)", r"\1xx\2", value)
