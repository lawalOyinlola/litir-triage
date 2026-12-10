"""Make a URL, domain or address safe to print (the minimal form; task 8 extends it).

Every dot, `@` and `://` goes into brackets, so the result passes the `Defanged` check in
`verdict.py`: no chat app, terminal or browser turns it back into a link.
"""

_DOTS = (".", "。", "．", "｡")  # the four dots IDNA treats as label separators (RFC 3490)


def defang(value: str) -> str:
    value = value.replace("://", "[://]").replace("@", "[@]")
    for dot in _DOTS:
        value = value.replace(dot, "[.]")
    return value.replace("http", "hxxp", 1) if value.startswith("http") else value
