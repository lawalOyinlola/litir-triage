"""The reported email as the triage UI shows it: disarmed at build time (task 16, D-153).

This is the first of three layers. The UI then shows the HTML in an iframe with an empty
`sandbox` attribute, and the frame's own Content Security Policy blocks every load. Each layer is
tested on its own, so a mistake in one is caught by the next.

What this layer does to the HTML:

- nh3 (ammonia) keeps an allowlist of tags and attributes. Scripts, styles blocks, forms, frames,
  objects and every event handler go. Inline `style` attributes stay, with only the properties
  below, none of which can load a URL.
- No `href`, `action` or `<base>` survives, and no `<meta>` (so no refresh). Each link keeps its
  text and gets a `title` with its defanged target, which the browser shows on hover. An existing
  `title` on a link is removed first: the sender could write a fake target there.
- An image keeps its `src` only when it is a `data:image/` URL. Every other image source is
  removed and counted, so the UI can say how many were blocked; loading one would tell the sender
  the email was opened.
- URLs, domains, email addresses and IP addresses in the text are defanged ("paypa1[.]example").
  Ordinary prose keeps its dots: only a word the engine would read as a link, or an address,
  changes. A word split across inline tags ("<b>login</b>.example.com") is read whole; a block
  tag or a line break ends a word.

The plain-text part is defanged the same way.
"""

import ipaddress
import re

import nh3
from pydantic import BaseModel, ConfigDict, Field
from selectolax.lexbor import LexborHTMLParser, LexborNode

from litir.defang import defang
from litir.parse import ParsedEmail
from litir.urls import _absolute, text_links

MAX_CHARS = 1_000_000  # of each part, before cleaning; a longer part is cut and marked
MAX_TITLE = 300  # characters of a link's shown target

_TAGS = (nh3.ALLOWED_TAGS - {"area", "map", "nav"}) | {"font"}
_ATTRIBUTES = {
    "*": {"style", "align", "valign", "width", "height", "dir", "lang", "bgcolor", "color",
          "border", "cellpadding", "cellspacing", "colspan", "rowspan"},
    "a": {"title"},
    "img": {"src", "alt"},
    "font": {"face", "size"},
}
# Every tag removed with its content: what it holds is code, or is not meant to be read.
_DROP = {"script", "style", "template", "noscript", "iframe", "frame", "frameset", "object",
         "embed", "applet", "svg", "math", "textarea", "select", "button", "title", "head"}
# CSS properties kept in `style`. None takes a URL, so no style can load anything.
_STYLE = {
    "color", "background-color", "font", "font-family", "font-size", "font-style", "font-weight",
    "line-height", "letter-spacing", "text-align", "text-decoration", "text-transform",
    "text-indent", "vertical-align", "white-space", "word-break", "overflow-wrap", "direction",
    "margin", "margin-top", "margin-right", "margin-bottom", "margin-left",
    "padding", "padding-top", "padding-right", "padding-bottom", "padding-left",
    "border", "border-top", "border-right", "border-bottom", "border-left", "border-color",
    "border-style", "border-width", "border-collapse", "border-spacing", "border-radius",
    "width", "min-width", "max-width", "height", "min-height", "max-height",
    "display", "list-style-type", "table-layout",
}
# The start of each url() in CSS: a quoted source to its closing quote or a line break (a
# CSS string can hold brackets and spaces), an unquoted one up to a quote, a bracket or a space.
# In a quoted source a backslash escapes the next character, a quote or a line break included,
# so the string goes on past it and a url() inside the string is not read as one.
# That is enough to tell an embedded source from a remote one. No closing ")" is needed, and the
# matches never overlap, so an unclosed "url(" or quote costs one pass over the CSS.
_CSS_URL = re.compile(
    r"""(?i)url[ \t\n\r\f]*\([ \t\n\r\f]*(?:"((?:[^"\\\n\r\f]|\\[\s\S])*)|'((?:[^'\\\n\r\f]|\\[\s\S])*)|([^'"()\s]*))"""
)
# ASCII whitespace only, as HTML reads attributes: a non-breaking space before "data:" makes the
# value a relative URL, which loads from the page's own address.
_DATA_IMAGE = re.compile(r"(?i)^[\t\n\f\r ]*data:image/")
# What the URL standard strips from both ends of a URL before it reads the scheme.
_URL_EDGE = "".join(map(chr, range(0x21)))
_HTML_SPACE = "\t\n\f\r "
# Sources inside the email itself: a data: URL, or a cid: reference to one of its own MIME parts.
_EMBEDDED = ("data:", "cid:")
# Tags that do not end a word: text on both sides of them reads as one run ("<b>login</b>.com").
_INLINE = {"a", "abbr", "b", "bdi", "bdo", "cite", "code", "data", "dfn", "em", "font", "i", "kbd",
           "mark", "q", "s", "samp", "small", "span", "strike", "strong", "sub", "sup", "time",
           "tt", "u", "var", "wbr"}


class Body(BaseModel):
    """What the UI shows of one email's body. Written next to its verdict, as JSON."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    html: str | None  # cleaned; None when the email has no HTML part
    text: str | None  # defanged; None when the email has no plain-text part
    remote_images: int = Field(ge=0)  # image sources removed, as the UI reports them
    cut: bool  # a part was past MAX_CHARS, or the parser stopped early (a limit)


# Reserved names (RFC 2606, RFC 6761) are not public suffixes, so the link finder skips them; the
# synthetic emails use them, and they are defanged like any other domain.
_RESERVED_HOST = re.compile(r"(?i)^(?:[^\W_][\w-]*\.)+(?:test|example|invalid|localhost)(?:[/:?#]|$)")
_EDGE = "([{<'\"`"
_TRAIL = ".,;:!?)]}>'\"`"


def _is_ip(word: str) -> bool:
    """A bare IPv4 or IPv6 address, with or without a scheme, a port or a path."""
    host = re.split(r"[/?#]", word.split("//", 1)[-1], maxsplit=1)[0]
    candidates = [host.strip("[]")]
    if host.count(":") == 1:  # an IPv4 address with a port
        candidates.append(host.split(":")[0])
    for candidate in candidates:
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            continue
        return True
    return False


def _is_link(word: str) -> bool:
    host = word.rsplit("@", 1)[1] if "@" in word else word
    return bool(
        text_links(host) or _RESERVED_HOST.match(host.split("//", 1)[-1]) or _is_ip(host)
    )


def _link_spans(text: str) -> list[tuple[int, int]]:
    """Where `text` holds a link, a domain or an address, as (start, end) pairs."""
    spans = []
    for match in re.finditer(r"\S+", text):
        word = match.group(0)
        # "(see example.com)." keeps its brackets; ".example.com" (after a line break) its dot
        core = word.lstrip(_EDGE + ".").rstrip(_TRAIL)
        if core and _is_link(core):
            start = match.start() + len(word) - len(word.lstrip(_EDGE + "."))
            spans.append((start, start + len(core)))
    return spans


def _defang_spans(text: str, spans: list[tuple[int, int]], offset: int = 0) -> str:
    """`text` with each part inside `spans` defanged; `offset` is where `text` starts in them."""
    parts, last = [], 0
    for start, end in spans:
        a, b = max(start - offset, last), min(end - offset, len(text))
        if a < b:
            parts += [text[last:a], defang(text[a:b])]
            last = b
    return "".join(parts) + text[last:]


def defang_text(text: str) -> str:
    """Defang each word that is a link, a domain or an address; leave the rest as it is."""
    return _defang_spans(text, _link_spans(text))


def _block(node: LexborNode) -> int:
    """The nearest ancestor that is not an inline tag: text in different blocks never joins."""
    parent = node.parent
    while parent is not None and parent.tag in _INLINE:
        parent = parent.parent
    return parent.mem_id if parent is not None else 0


def _text_runs(body: LexborNode) -> list[list[LexborNode]]:
    """The text nodes in order, grouped into runs that read as one line of words."""
    runs: list[list[LexborNode]] = [[]]
    for node in body.traverse(include_text=True):
        if node.tag != "-text":
            if node.tag not in _INLINE:
                runs.append([])  # a block, a line break or an image ends the run
            continue
        if runs[-1] and _block(runs[-1][-1]) != _block(node):
            runs.append([])  # the last block closed between the two
        runs[-1].append(node)
    return [run for run in runs if run]


def _is_remote(source: str) -> bool:
    source = source.strip(_URL_EDGE).lower()
    return bool(source) and not source.startswith(_EMBEDDED)


def _css_sources(css: str) -> list[str]:
    return [next(g for g in match.groups() if g is not None) for match in _CSS_URL.finditer(css)]


def _srcset_sources(srcset: str) -> list[str]:
    """Each candidate's URL in a `srcset`, read as the HTML standard does.

    A URL runs to the next space, so the commas inside a data: URL stay in it; only a comma after
    a candidate's descriptors ("2x", "100w") ends the candidate. A comma inside brackets does not:
    "(" opens a bracket and the next ")" closes it, without nesting. A candidate with broken
    descriptors is still returned: a browser drops it, so counting it can only count one too many.
    """
    sources, i, n = [], 0, len(srcset)
    while i < n:
        while i < n and srcset[i] in _HTML_SPACE + ",":
            i += 1
        start = i
        while i < n and srcset[i] not in _HTML_SPACE:
            i += 1
        url = srcset[start:i]
        if url.endswith(","):  # a candidate with no descriptors ends at its own comma
            url = url.rstrip(",")
        else:
            in_brackets = False  # skip the descriptors, up to a comma outside brackets
            while i < n and (srcset[i] != "," or in_brackets):
                if srcset[i] == "(":
                    in_brackets = True
                elif srcset[i] == ")":
                    in_brackets = False
                i += 1
        if url:
            sources.append(url)
    return sources


def _remote_images(tree: LexborHTMLParser) -> int:
    """Each element that would load an image from outside the email counts once, whatever it
    holds (a src, a srcset, a background, several url() in its style). In a <style> block each
    remote url() counts: each belongs to a rule of its own."""
    count = 0
    for node in tree.css("*"):  # each element once
        attributes = node.attributes
        sources = [attributes.get("background") or ""]
        sources += _css_sources(attributes.get("style") or "")
        if node.tag in ("img", "input"):
            sources.append(attributes.get("src") or "")
        if node.tag == "img":
            sources += _srcset_sources(attributes.get("srcset") or "")
        count += any(_is_remote(source) for source in sources)
        if node.tag == "style":
            count += sum(_is_remote(source) for source in _css_sources(node.text() or ""))
    return count


def _keep_src(tag: str, attribute: str, value: str) -> str | None:
    if attribute == "src":
        return value if tag == "img" and _DATA_IMAGE.match(value) else None
    return value


def clean_html(html: str) -> tuple[str, int]:
    """The HTML with nothing in it able to act, and the number of remote images removed."""
    tree = LexborHTMLParser(html)
    remote = _remote_images(tree)
    base_node = tree.css_first("base[href]")
    base = _absolute(base_node.attributes.get("href") or "", None) if base_node else None
    for link in tree.css("a"):
        href = link.attributes.get("href")
        if "title" in link.attrs:
            del link.attrs["title"]
        if href and href.strip():
            target = _absolute(href, base) or href.strip()
            link.attrs["title"] = defang(target[:MAX_TITLE])
    body = tree.body.html if tree.body else ""
    cleaned = nh3.clean(
        body or "",
        tags=_TAGS,
        clean_content_tags=_DROP,
        attributes=_ATTRIBUTES,
        attribute_filter=_keep_src,
        url_schemes={"data"},
        link_rel=None,
        filter_style_properties=_STYLE,
        strip_comments=True,
    )
    # Text nodes last, so a link or address written in the text is defanged too. Each run of text
    # is read whole, so a domain split by inline tags is found, and each node gets its own part.
    # The runs are collected before any node is replaced: changing the tree while walking it
    # crashes the parser.
    tree = LexborHTMLParser(cleaned)
    if tree.body is None:
        return "", remote
    for run in _text_runs(tree.body):
        values = [node.text_content or "" for node in run]
        spans = _link_spans("".join(values))  # in order, and apart
        offset = first = 0
        for node, value in zip(run, values, strict=True):
            end = offset + len(value)
            while first < len(spans) and spans[first][1] <= offset:
                first += 1  # spans that ended before this node are done
            last = first
            while last < len(spans) and spans[last][0] < end:
                last += 1  # a span that runs on past this node stays for the next one
            shown = _defang_spans(value, spans[first:last], offset)
            offset = end
            if shown != value:
                node.replace_with(shown)  # a string goes in as text, never as markup
    for image in tree.css("img[alt]"):
        image.attrs["alt"] = defang_text(image.attributes.get("alt") or "")
    return tree.body.inner_html or "", remote


def body_of(email: ParsedEmail) -> Body:
    """The first HTML part and the first plain-text part, each disarmed."""
    cut = email.limit_hit is not None
    html = text = None
    remote = 0
    if email.html:
        raw = email.html[0]
        cut = cut or len(raw) > MAX_CHARS
        html, remote = clean_html(raw[:MAX_CHARS])
    if email.text:
        raw = email.text[0]
        cut = cut or len(raw) > MAX_CHARS
        text = defang_text(raw[:MAX_CHARS])
    return Body(html=html or None, text=text or None, remote_images=remote, cut=cut)
