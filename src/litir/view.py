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
- URLs, domains and addresses in the text are defanged ("paypa1[.]example"). Ordinary prose keeps
  its dots: only a word the engine would read as a link, or an address, changes.

The plain-text part is defanged the same way.
"""

import re

import nh3
from pydantic import BaseModel, ConfigDict, Field
from selectolax.lexbor import LexborHTMLParser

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
_CSS_URL = re.compile(r"(?i)url\s*\(")
_DATA_IMAGE = re.compile(r"(?i)^\s*data:image/")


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


def _is_link(word: str) -> bool:
    host = word.rsplit("@", 1)[1] if "@" in word else word
    return bool(text_links(host) or _RESERVED_HOST.match(host.split("//", 1)[-1]))


def defang_text(text: str) -> str:
    """Defang each word that is a link, a domain or an address; leave the rest as it is."""

    def one(match: re.Match[str]) -> str:
        word = match.group(0)
        core = word.lstrip(_EDGE).rstrip(_TRAIL)  # "(see example.com)." keeps its brackets
        if not core or not _is_link(core):
            return word
        start = word.index(core)
        return word[:start] + defang(core) + word[start + len(core) :]

    return re.sub(r"\S+", one, text)


def _remote_images(tree: LexborHTMLParser) -> int:
    count = 0
    for node in tree.css("img, input, [background], [style]"):
        src = node.attributes.get("src") or ""
        if node.tag in ("img", "input") and src and not src.strip().lower().startswith("data:"):
            count += 1
        if node.tag == "img" and node.attributes.get("srcset"):
            count += 1
        if node.attributes.get("background"):
            count += 1
        count += len(_CSS_URL.findall(node.attributes.get("style") or ""))
    for node in tree.css("style"):
        count += len(_CSS_URL.findall(node.text() or ""))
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
    # Text nodes last, so a link or address written in the text is defanged too. The nodes are
    # collected before any is replaced: changing the tree while walking it crashes the parser.
    tree = LexborHTMLParser(cleaned)
    if tree.body is None:
        return "", remote
    nodes = [n for n in tree.body.traverse(include_text=True) if n.tag == "-text"]
    for node in nodes:
        value = node.text_content or ""
        shown = defang_text(value)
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
