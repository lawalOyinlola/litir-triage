"""Links in the body: where each one goes, what its text claims, and who hosts it (task 8, D-142).

Nothing here opens a link. The HTML is read by Lexbor (through selectolax), a parser that follows
the WHATWG HTML standard as browsers do, so a link hidden in broken markup is found where the
reader's browser would find it. It parses only: no script runs and nothing loads.

- HTML: the `href` of `<a>` and `<area>`, a `<form>` action and a `<meta>` refresh target, made
  absolute against `<base href>`; and links written as text outside `<a>`, which mail apps turn
  into links.
- Text: `http(s)://` and `ftp://` URLs, `www.` names, and bare names such as `example[.]com/login`
  when the ending is a public suffix (a name ending in `.zip` counts: it is a real top-level
  domain, made to look like a file).
- Each host is read as a browser reads it: a backslash ends the host like a slash, everything
  before an `@` is a user name, and percent escapes and IDNA are undone ("%70aypal" is "paypal").
- A link's text and its target do not match when the text names a domain of another organisation
  than the one the link goes to.
- Shortener and free-hosting hosts come from Sublime Security's lists (MIT), vendored in
  `data/` with their hashes.

Every value that leaves this module for the verdict is defanged.
"""

import re
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, unquote, urljoin, urlsplit

from publicsuffixlist import PublicSuffixList
from selectolax.lexbor import LexborHTMLParser

from litir.defang import URL_NOISE, defang
from litir.domains import normalise_domain, organisational_domain
from litir.parse import ParsedEmail
from litir.verdict import UrlFinding

if TYPE_CHECKING:  # intel.py imports this module
    from litir.intel import Intel

MAX_LINKS = 200  # distinct links kept per email; a list of thousands is noise, not evidence
MAX_URL = 2048  # characters; a longer "link" is kept cut, and cut before it is defanged
MAX_TEXT = 200  # characters of a link's visible text
SCHEMES = ("http", "https", "ftp")  # links with a host; mailto, tel and cid are not
_PSL = PublicSuffixList()
# Text is cut into tokens at whitespace and quotes first, and each token is checked on its own, so
# no pattern ever scans the whole body from every position.
_TOKEN = re.compile(r"[^\s<>\"'`]+")
_SCHEME = re.compile(r"(?i)(?:https?|ftp)://")
_EDGE = "([{<'\"`"
_TRAIL = ".,;:!?)]}>'\"`"
_LABEL = r"[^\W_](?:[\w-]{0,61}[^\W_])?"
_HOST = re.compile(rf"(?:{_LABEL}\.)+{_LABEL}")
# Microsoft Safe Links wraps each link when Outlook delivers it ("?url=<the link>"). The wrapper is
# the receiver's, not the sender's, so the link inside is the one judged.
_SAFE_LINKS = ".safelinks.protection.outlook.com"
_C0_AND_SPACE = "".join(map(chr, range(0x21)))
_ANY_SCHEME = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*):")
_REFRESH = re.compile(r"(?i)url\s*=\s*['\"]?([^'\"]+)")


@dataclass(frozen=True)
class Link:
    url: str  # as written, with tabs and line breaks removed and the scheme in lower case
    host: str | None  # as a browser reads it, normalised; None when there is no usable host
    visible_text: str | None  # the text of an <a> or <area>; None for links found as text


# --- Host lists ------------------------------------------------------------------------------


@cache
def _hosts(name: str) -> frozenset[str]:
    """One vendored list. Sublime's files have a blank line, a trailing space and one malformed
    entry; those are skipped, and the hash test pins the file, so the count cannot change."""
    text = files("litir.data").joinpath(name).read_text(encoding="utf-8")
    lines = (line.strip().lower() for line in text.splitlines())
    return frozenset(line for line in lines if _HOST.fullmatch(line))


def _listed(host: str, entries: frozenset[str]) -> str | None:
    """The entry that `host` is, or is under. One set lookup per label, so every link of a
    long email can be checked."""
    labels = host.split(".")
    for i in range(len(labels)):
        if (name := ".".join(labels[i:])) in entries:
            return name
    return None


def is_shortener(host: str | None) -> bool:
    return bool(host) and _listed(host, _hosts("url_shorteners.txt")) is not None


def is_free_hosting(host: str | None) -> bool:
    """A file host, or a subdomain of a host that gives anyone a subdomain.

    On a subdomain host the bare name and `www.` are the provider's own site, as Sublime reads it.
    """
    if not host:
        return False
    if _listed(host, _hosts("free_file_hosts.txt")):
        return True
    labels = host.split(".")
    if labels[0] == "www":  # www is the provider's site; a name under it is a user's
        labels = labels[1:]
    parent = ".".join(labels[1:])
    return bool(parent) and _listed(parent, _hosts("free_subdomain_hosts.txt")) is not None


# --- Reading a URL as a browser does ---------------------------------------------------------


def _clean(url: str) -> str:
    # A browser strips spaces and control characters at both ends and drops tabs and line breaks
    # inside ("ht\ttps:").
    return URL_NOISE.sub("", url).strip(_C0_AND_SPACE)


def _scheme(url: str) -> tuple[str | None, str]:
    """The scheme in lower case and the rest, or None and the whole URL when it is relative."""
    match = _ANY_SCHEME.match(url)
    return (match.group(1).lower(), url[match.end() :]) if match else (None, url)


def host_of(url: str) -> str | None:
    """The host a browser would contact for `url`, lower case and in punycode."""
    try:
        host = urlsplit(url).hostname
    except ValueError:  # a broken "[...]" address
        return None
    if not host:
        return None
    return normalise_domain(unquote(host))


def _absolute(href: str, base: str | None) -> str | None:
    """`href` as the absolute URL a browser opens, or None when it is not an http(s) or ftp link.

    These follow the WHATWG URL standard for the special schemes: a backslash is a slash, any
    number of slashes may come before the host ("https:///host", "https:host"), and only a link
    with the base's own scheme and no "//" is read against the base ("https:page").
    """
    scheme, rest = _scheme(_clean(href))
    if scheme is not None and scheme not in SCHEMES:
        return None  # mailto, tel, javascript, data
    rest = rest.replace("\\", "/")  # every base here has a special scheme, so relative links too
    base_scheme = _scheme(base)[0] if base else None
    if scheme and (scheme != base_scheme or rest.startswith("//")):
        return f"{scheme}://{rest.lstrip('/')}"
    if base:
        try:
            joined = urljoin(base, rest)
        except ValueError:  # a broken "[...]" address in the link
            return None
        return _absolute(joined, None)  # once more, for "///host" that urljoin keeps as it is
    if rest.startswith("//"):  # no base: a scheme-relative link opens over https
        return "https://" + rest.lstrip("/")
    return None


def unwrap(url: str) -> str:
    """The link inside a Safe Links wrapper, or `url` itself. Three levels at most."""
    for _ in range(3):
        host = host_of(url)
        if not host or not host.endswith(_SAFE_LINKS):
            break
        try:
            inner = parse_qs(urlsplit(url).query).get("url")
        except ValueError:
            break
        target = _absolute(inner[0], None) if inner else None
        if not target:
            break
        url = target
    return url


def _link(url: str, visible_text: str | None = None) -> Link:
    url = unwrap(url)
    return Link(url, host_of(url), visible_text)


# --- Finding links ---------------------------------------------------------------------------


def text_links(text: str) -> list[str]:
    """Each link written as text, in order: what a mail app would make clickable."""
    found = []
    for match in _TOKEN.finditer(text):
        token = match.group(0).lstrip(_EDGE).rstrip(_TRAIL)
        start = _SCHEME.search(token)
        if start:
            url = token[start.start() :]
        elif token.lower().startswith("www."):
            url = "http://" + token
        else:
            host = re.split(r"[/?#:]", token, maxsplit=1)[0]
            if not _HOST.fullmatch(host) or not _public_suffix(host):  # an address fails here
                continue
            url = "http://" + token
        url = _absolute(url, None)
        if url and host_of(url):
            found.append(url)
    return found


def _public_suffix(host: str) -> bool:
    """Whether `host` ends in a listed public suffix and has a name in front of it."""
    domain = normalise_domain(host)
    if not domain or not re.search(r"[a-z]", domain.rsplit(".", 1)[-1]):
        return False
    suffix = _PSL.publicsuffix(domain, accept_unknown=False)
    return bool(suffix) and domain != suffix


def html_links(html: str) -> list[Link]:
    tree = LexborHTMLParser(html)
    # Script and style are never shown, so their text is not a link's text or a text link.
    tree.strip_tags(["script", "style"])
    base_node = tree.css_first("base[href]")
    base = _absolute(base_node.attributes.get("href") or "", None) if base_node else None
    links = []
    for node in tree.css("a[href], area[href], form[action], meta[http-equiv]"):
        if node.tag == "meta":
            if (node.attributes.get("http-equiv") or "").lower() != "refresh":
                continue
            target = _REFRESH.search(node.attributes.get("content") or "")
            raw, text = (target.group(1) if target else None), None
        elif node.tag == "form":
            raw, text = node.attributes.get("action"), None
        else:
            raw = node.attributes.get("href")
            # No separator: "exam<b>ple</b>[.]com" shows as one word, and a space would hide it.
            text = " ".join(node.text(deep=True, separator="").split()) or None
            if node.tag == "area":
                text = node.attributes.get("alt") or text
        url = _absolute(raw, base) if raw else None
        if url:
            links.append(_link(url, text))
    # Links written as text in the HTML. Text inside <a> belongs to that link.
    tree.strip_tags(["a", "title", "head"])
    body = tree.body.text(separator=" ") if tree.body else ""
    links.extend(_link(url) for url in text_links(body))
    return links


def links(email: ParsedEmail) -> list[Link]:
    found: list[Link] = []
    for html in email.html:
        found.extend(html_links(html))
    for text in email.text:
        found.extend(_link(url) for url in text_links(text))
    return found


# --- Findings --------------------------------------------------------------------------------


def text_href_mismatch(link: Link) -> bool:
    """The visible text names a domain of another organisation than the link's host."""
    if not link.visible_text or not link.host:
        return False
    target = organisational_domain(link.host)
    for url in text_links(link.visible_text):
        shown = host_of(unwrap(url))
        if shown and organisational_domain(shown) != target:
            return True
    return False


@dataclass(frozen=True)
class _Finding:
    url: str
    visible_text: str | None
    mismatch: bool
    shortener: bool
    free_hosting: bool


def _findings(email: ParsedEmail) -> tuple[list[_Finding], dict[str, bool]]:
    """One finding per distinct URL, in the order found, at most MAX_LINKS; and which checks
    any link fired, counted over every link, so a link past the cap still counts."""
    by_url: dict[str, _Finding] = {}
    fired = {"text_href_mismatch": False, "shortener": False, "free_hosting": False}
    for link in links(email):
        mismatch = text_href_mismatch(link)
        shortener, free = is_shortener(link.host), is_free_hosting(link.host)
        fired["text_href_mismatch"] |= mismatch
        fired["shortener"] |= shortener
        fired["free_hosting"] |= free
        seen = by_url.get(link.url)
        if seen is None:
            if len(by_url) < MAX_LINKS:
                by_url[link.url] = _Finding(link.url, link.visible_text, mismatch, shortener, free)
        elif mismatch and not seen.mismatch:
            # The same URL twice: keep the text that does not match, it is the evidence.
            by_url[link.url] = _Finding(
                link.url, link.visible_text, True, seen.shortener, seen.free_hosting
            )
        elif seen.visible_text is None and link.visible_text:
            by_url[link.url] = _Finding(
                link.url, link.visible_text, seen.mismatch, seen.shortener, seen.free_hosting
            )
    return list(by_url.values()), fired


def check(email: ParsedEmail) -> dict[str, object]:
    """The URL facts the rules read. Each is None when the email has no link."""
    found, fired = _findings(email)
    if not found:
        return {"text_href_mismatch": None, "shortener": None, "free_hosting": None}
    return fired


def url_findings(email: ParsedEmail, intel: "Intel | None" = None) -> tuple[UrlFinding, ...]:
    """The verdict's `urls`, defanged, with what `intel` says about each (task 10)."""
    return tuple(
        UrlFinding(
            defanged_url=defang(f.url[:MAX_URL]),
            visible_text=defang(f.visible_text[:MAX_TEXT]) if f.visible_text else None,
            text_href_mismatch=f.mismatch,
            shortener=f.shortener,
            free_hosting=f.free_hosting,
            intel=intel.lookup("url", f.url) if intel else (),
        )
        for f in _findings(email)[0]
    )
