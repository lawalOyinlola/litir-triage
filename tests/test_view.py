"""The first layer of the email view: the body is disarmed at build time (task 16, D-153)."""

import time
from pathlib import Path

import pytest
from selectolax.lexbor import LexborHTMLParser

from litir.parse import parse
from litir.urls import text_links
from litir.view import body_of, clean_html, defang_text

ROOT = Path(__file__).resolve().parent.parent
HOSTILE = """<html><head><title>Bank</title>
<meta http-equiv="refresh" content="0;url=https://login.example.test/">
<base href="https://evil.example.test/">
<style>p { background: url(https://track.example.test/a.png) }</style></head>
<body onload="steal()"><script>parent.postMessage("ran", "*")</script>
<p style="color: red; background: url(https://track.example.test/b.png)">Hello</p>
<a href="/reset" title="https://bank.example.com/">Sign in</a>
<a title="https://bank.example.com/">no target</a>
<img src="https://track.example.test/pixel.gif" alt="logo">
<img src="data:image/png;base64,iVBORw0KGgo=" onerror="steal()">
<img src="data:text/html;base64,PHNjcmlwdD4=">
<form action="https://login.example.test/"><input name="password"></form>
<iframe src="https://frame.example.test/"></iframe>
<svg onload="steal()"><a href="javascript:steal()">x</a></svg>
<a href="java&#x09;script:steal()">tabbed</a></body></html>"""


@pytest.fixture(scope="module")
def cleaned() -> tuple[LexborHTMLParser, int]:
    html, remote = clean_html(HOSTILE)
    return LexborHTMLParser(html), remote


def test_nothing_that_runs_survives(cleaned):
    tree, _ = cleaned
    html = tree.html.lower()
    for tag in ("script", "style", "form", "input", "iframe", "svg", "meta", "base", "title"):
        assert not tree.css(tag), tag
    assert "postmessage" not in html and "steal()" not in html.replace("javascript[:]steal()", "")
    assert not any(a.startswith("on") for node in tree.css("*") for a in node.attributes)
    # Removed with their content: the page title and the CSS do not turn into visible text.
    assert "Bank" not in tree.body.text() and "background" not in html


def test_no_link_target_survives_and_each_link_shows_its_defanged_target(cleaned):
    tree, _ = cleaned
    assert not tree.css("[href], [action], [srcset], [background]")
    titles = [a.attributes.get("title") for a in tree.css("a")]
    # Resolved against <base>, as a browser would; the sender's own title is replaced or removed.
    # A javascript: target is shown too, defanged: the IT lead sees what the link would have run.
    assert titles == ["hxxps[://]evil[.]example[.]test/reset", None, "javascript[:]steal()"]


def test_only_data_images_keep_a_source_and_remote_ones_are_counted(cleaned):
    tree, remote = cleaned
    sources = [i.attributes.get("src") for i in tree.css("img")]
    assert sources == [None, "data:image/png;base64,iVBORw0KGgo=", None]  # data:text/html goes
    assert remote == 3  # the <img>, and the url() in the style block and in the style attribute
    assert "url(" not in tree.html and tree.css_first("p").attributes["style"] == "color:red"


def test_links_domains_and_addresses_in_text_are_defanged_and_prose_is_not():
    text = "See https://login.example.test/a, paypa1.example or bob@example.com. Dr. Smith, v1.2."
    assert defang_text(text) == (
        "See hxxps[://]login[.]example[.]test/a, paypa1[.]example or bob[@]example[.]com. "
        "Dr. Smith, v1.2."
    )


def test_text_inside_the_html_is_defanged_as_text_not_markup():
    html, _ = clean_html("<p>Go to www.example.com &lt;script&gt;x&lt;/script&gt;</p>")
    assert html == "<p>Go to www[.]example[.]com &lt;script&gt;x&lt;/script&gt;</p>"


def test_an_unclosed_css_url_is_read_in_one_pass():
    # Each "url(" used to scan the rest of the line for a ")": 8,000 took over a second.
    started = time.perf_counter()
    _, remote = clean_html("<style>" + "url(" * 50_000 + "</style>")
    _, quoted = clean_html("<style>" + 'url("' * 50_000 + "</style>")
    assert time.perf_counter() - started < 1
    assert remote <= 50_000  # malformed CSS: at most one count per "url("
    assert quoted <= 50_000


def test_a_domain_split_over_many_inline_tags_is_still_defanged():
    html, _ = clean_html("<p>" + "".join(f"<b>{c}</b>" for c in "login.example.com") + " and x.test</p>")
    assert "".join(LexborHTMLParser(html).body.text()).startswith("login[.]example[.]com and x[.]test")


def test_ip_addresses_in_text_are_defanged():
    text = "From 192.0.2.1, http://198.51.100.7:8080/x and 2001:db8::1 at 10:30."
    assert defang_text(text) == (
        "From 192[.]0[.]2[.]1, hxxp[://]198[.]51[.]100[.]7:8080/x and 2001[:]db8[:][:]1 at 10:30."
    )
    html, _ = clean_html("<p>Server 192.0.2.1 is down</p>")
    assert html == "<p>Server 192[.]0[.]2[.]1 is down</p>"


def test_a_domain_split_by_inline_tags_is_defanged_and_blocks_stay_apart():
    html, _ = clean_html("<p>Go to <b>login</b>.example.com today</p><p>The end.</p><p>com is here</p>")
    assert html == "<p>Go to <b>login</b>[.]example[.]com today</p><p>The end.</p><p>com is here</p>"
    html, _ = clean_html("<div><p>see example</p>.com</div><p>a<br>.example.com</p>")
    assert "see example</p>.com" in html  # a closed block ends the word
    assert "a<br>.example[.]com" in html  # so does a line break; the domain after it is defanged


@pytest.mark.parametrize(
    ("html", "remote"),
    [
        ('<img src="https://t.example.test/a.png" style="width:1px">', 1),  # counted once
        ('<img src="cid:part1@example.test"><td background="cid:x"></td>', 0),  # the email's own parts
        ("<div style=\"background:url('data:image/png;base64,AA')\"></div>", 0),
        ("<style>a{background:url(https://t.example.test/a)} b{background:url(cid:y)}</style>", 1),
        ('<img srcset="https://t.example.test/1x.png 1x, https://t.example.test/2x.png 2x">', 1),
        # One element counts once, whatever it holds: a src and a srcset, or two url() in a style.
        ('<img src="https://t.example.test/a.png" srcset="https://t.example.test/b.png 2x">', 1),
        ('<div style="background:url(https://t.example.test/a),url(https://t.example.test/b)">', 1),
        # A data: URL's commas are not candidate separators, so these are embedded, not remote.
        ('<img srcset="data:image/png;base64,AAAA 1x, data:image/png;base64,BBBB 2x">', 0),
        ('<img srcset="data:image/png;base64,AAAA 1x,https://t.example.test/2x.png 2x">', 1),
        ('<div style="background:url(  )"></div><div style="background:url()"></div>', 0),
        # A bracket opens once and the next ")" closes it, so the comma after "((broken)" ends the
        # first candidate and the second is still read.
        ('<img srcset="cid:x ((broken), https://t.example.test/pixel.png 2x">', 1),
        # A quoted CSS source keeps its spaces and brackets; the URL parser drops the spaces.
        ("<div style=\"background:url(' https://t.example.test/a')\"></div>", 1),
        ("<style>a{background:url(\"(x) https://t.example.test/a\")}</style>", 1),
        ("<div style=\"background:url(' data:image/png;base64,AA')\"></div>", 0),
        # A line break ends a CSS string, and CSS counts a form feed or a CR as one (the HTML
        # parser already turns a CR into LF), so the url() after it is read.
        ('<style>a{background:url("data:,x\fb{background:url(https://t.example.test/a)}</style>', 1),
        ('<style>a{background:url("data:,x\rb{background:url(https://t.example.test/a)}</style>', 1),
        # A backslash before a line break or a quote escapes it, so the string goes on and the
        # url() inside it is text, not a source.
        ('<style>a{background:url("data:,x\\\fb{background:url(https://t.example.test/a)}")}</style>', 0),
        ('<style>a{background:url("data:,x\\"b{background:url(https://t.example.test/a)}")}</style>', 0),
        # A non-breaking space is not one the URL parser drops: the source is a relative URL.
        ('<img srcset="\u00a0data:image/png;base64,AAAA 1x">', 1),
        ('<img src="\u00a0data:image/png;base64,AAAA">', 1),
    ],
)
def test_only_sources_outside_the_email_count_as_remote_images(html, remote):
    assert clean_html(html)[1] == remote


def test_an_image_source_with_a_non_breaking_space_before_data_is_removed():
    # HTML strips only ASCII spaces, so the browser would read this as a relative URL and load it.
    html, remote = clean_html('<img src="\u00a0data:image/png;base64,AAAA">')
    assert (html, remote) == ("<img>", 1)
    assert clean_html('<img src=" data:image/png;base64,AAAA">') == (
        '<img src=" data:image/png;base64,AAAA">',
        0,
    )


@pytest.mark.parametrize("folder", ["corpus/public/sublime", "corpus/benign", "corpus/synthetic"])
def test_no_committed_email_shows_a_live_link(folder):
    for path in sorted((ROOT / folder).glob("*.eml")):
        body = body_of(parse(path.read_bytes()))
        tree = LexborHTMLParser(body.html or "")
        assert not tree.css("[href], [action], script, iframe, form"), path.name
        assert not [s for i in tree.css("img[src]") if not (s := i.attributes["src"]).startswith("data:")]
        # Each text node on its own: joined without a space, "representative." and "To" would
        # read as a domain that is not in the email.
        for text in (tree.body.text(separator=" ") if tree.body else "", body.text or ""):
            assert not text_links(text), path.name


def test_a_part_past_the_limit_is_cut_and_marked(monkeypatch):
    monkeypatch.setattr("litir.view.MAX_CHARS", 10)
    body = body_of(parse(b"Content-Type: text/plain\r\n\r\n" + b"a" * 50 + b"\r\n"))
    assert body.text == "a" * 10 and body.cut


def test_an_email_without_a_body_gives_none():
    body = body_of(parse(b"Subject: hi\r\n\r\n"))
    assert body.html is None and body.text is None and not body.cut
