import hashlib
import json
import re
import time
from importlib.resources import files
from pathlib import Path

import pytest

from litir import urls
from litir.parse import parse
from litir.sender import load_watchlist, sender_signals
from litir.urls import (
    MAX_LINKS,
    MAX_TEXT,
    Link,
    host_of,
    html_links,
    is_free_hosting,
    is_shortener,
    links,
    text_href_mismatch,
    text_links,
    unwrap,
    url_findings,
)
from litir.verdict import _check_defanged

ROOT = Path(__file__).resolve().parent.parent
WATCHLIST = load_watchlist(ROOT / "rules" / "watchlist.yml")


def html_email(body: str) -> bytes:
    head = "From: <a@example.com>\nSubject: t\nMIME-Version: 1.0\nContent-Type: text/html\n\n"
    return (head + body + "\n").replace("\n", "\r\n").encode()


def text_email(body: str) -> bytes:
    return ("From: <a@example.com>\nSubject: t\n\n" + body + "\n").replace("\n", "\r\n").encode()


# --- Vendored lists --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name, sha256, entries",
    [
        ("url_shorteners.txt", "330140fcb79be47cdf89ea81e72262cd48cd4f638f20d6cce4fcb391cf8763e4", 363),
        ("free_file_hosts.txt", "fcb932eeb7201b0669b1f714f8f05315546d19d8beeaf9859c7388ea43e4952e", 212),
        (
            "free_subdomain_hosts.txt",
            "4e40b315b83dd694892ce7b8232ac02c76d406a75b1eaafa4d5769b353278392",
            315,  # 316 lines, one of them blank
        ),
    ],
)
def test_the_vendored_host_lists_are_the_pinned_ones(name, sha256, entries):
    assert hashlib.sha256(files("litir.data").joinpath(name).read_bytes()).hexdigest() == sha256
    assert len(urls._hosts(name)) == entries


@pytest.fixture
def reserved_lists(monkeypatch):
    """Reserved names stand in for the real hosts (D-135)."""
    lists = {
        "url_shorteners.txt": frozenset({"short.invalid"}),
        "free_file_hosts.txt": frozenset({"files.invalid"}),
        "free_subdomain_hosts.txt": frozenset({"sites.invalid"}),
    }
    monkeypatch.setattr(urls, "_hosts", lists.__getitem__)


def test_a_shortener_and_its_subdomains_count(reserved_lists):
    assert is_shortener("short.invalid")
    assert is_shortener("go.short.invalid")
    assert not is_shortener("notshort.invalid")
    assert not is_shortener(None)


def test_free_hosting_needs_a_user_subdomain_on_a_subdomain_host(reserved_lists):
    assert is_free_hosting("files.invalid")  # a file host's own name holds the files
    assert is_free_hosting("phish.sites.invalid")
    assert not is_free_hosting("sites.invalid")  # the provider's own site
    assert not is_free_hosting("www.sites.invalid")
    assert not is_free_hosting("example.com")


# --- Reading a URL as a browser does ---------------------------------------------------------


@pytest.mark.parametrize(
    "url, host",
    [
        ("https://example.com/a", "example.com"),
        ("https://user@example.net/", "example.net"),  # before the @ is a user name
        ("https://example.com@example.net/", "example.net"),
        ("https://%65xample.net/", "example.net"),  # a browser decodes the escape
        ("https://EXAMPLE.net./", "example.net"),
        ("https://bücher.example/", "xn--bcher-kva.example"),
        ("https://[2001:db8::1]:8080/", "2001:db8::1"),
        ("https://[broken/", None),
    ],
)
def test_host_of(url, host):
    assert host_of(url) == host


def test_a_backslash_ends_the_host_as_in_a_browser():
    # urlsplit alone reads the host after the "@"; a browser stops at the backslash.
    [link] = html_links('<a href="https://example.net\\@example.com/">x</a>')
    assert link.host == "example.net"


def test_tabs_and_line_breaks_inside_a_link_are_dropped():
    [link] = html_links('<a href=" ht\ttps://exa\nmple.net/a ">x</a>')
    assert link.url == "https://example.net/a"


@pytest.fixture
def reserved_safe_links(monkeypatch):
    """A reserved name stands in for the Safe Links host (D-135)."""
    monkeypatch.setattr(urls, "_SAFE_LINKS", ".safelinks.invalid")


def test_safe_links_are_unwrapped(reserved_safe_links):
    inner = "https%3A%2F%2Fexample.net%2Fa%3Fb%3D1"
    wrapped = f"https://eur01.safelinks.invalid/?url={inner}&data=x"
    assert unwrap(wrapped) == "https://example.net/a?b=1"
    twice = "https://eur01.safelinks.invalid/?url=" + wrapped.replace(
        "%", "%25"
    ).replace("?", "%3F").replace("&", "%26").replace("=", "%3D").replace(":", "%3A").replace(
        "/", "%2F"
    )
    assert unwrap(twice) == "https://example.net/a?b=1"


@pytest.mark.parametrize(
    "url",
    [
        "https://safelinks.invalid.example.net/?url=https%3A%2F%2Fexample.org",
        "https://eur01.safelinks.invalid/?url=javascript%3Aalert(1)",
        "https://eur01.safelinks.invalid/?data=x",
    ],
)
def test_only_a_real_safe_links_wrapper_with_a_web_link_is_unwrapped(url, reserved_safe_links):
    assert unwrap(url) == url


# --- Finding links ---------------------------------------------------------------------------


def test_links_in_text():
    text = (
        "Visit https://example.com/a, or www.example.net. Log in at example.org/login "
        "(or https://x.example.com/p). Mail me@example.com; file.txt is not a link."
    )
    assert text_links(text) == [
        "https://example.com/a",
        "http://www.example.net",
        "http://example.org/login",
        "https://x.example.com/p",
    ]


def test_a_bare_name_counts_only_with_a_public_suffix():
    assert text_links("open example.com now") == ["http://example.com"]
    assert text_links("open invoice.test or report.docx") == []
    assert text_links("a site in co.uk") == []  # a suffix alone names no site


def test_links_in_html():
    html = """<html><head><base href="https://example.com/d/"></head><body>
      <a href="page">relative</a>
      <a href="//cdn.example.net/x">scheme-relative</a>
      <a href="mailto:a@example.com">mail</a>
      <area href="https://example.org/map" alt="Map">
      <form action="/post"></form>
      <meta http-equiv="Refresh" content="0; URL='https://example.org/next'">
      <script>var u = "https://example.org/hidden"</script>
      <p>Plain text: www.example.net/text</p>
    </body></html>"""
    assert [(link.url, link.visible_text) for link in html_links(html)] == [
        ("https://example.com/d/page", "relative"),
        ("https://cdn.example.net/x", "scheme-relative"),
        ("https://example.org/map", "Map"),
        ("https://example.com/post", None),
        ("https://example.org/next", None),
        ("http://www.example.net/text", None),
    ]


def test_a_relative_link_without_a_base_is_not_a_link():
    assert html_links('<a href="/page">x</a><a href="#top">y</a>') == []


def test_a_scheme_relative_link_without_a_base_opens_over_https():
    [link] = html_links('<a href="//example.net/a">x</a>')
    assert link.url == "https://example.net/a"


def test_the_text_of_a_link_is_not_counted_again_as_a_text_link():
    [link] = html_links('<a href="https://example.net/">www.example.com</a>')
    assert link.visible_text == "www.example.com"


def test_markup_is_read_as_the_html_standard_reads_it():
    # "<a" here is an attribute name of <p>, so no browser shows a link.
    assert html_links("<p <a href=https://example.net/a>Sign in</a>") == []
    # A textarea shows its markup as text: the URL is a text link, not an <a> with visible text.
    [link] = html_links('<textarea><a href="https://example.net/a">x</a></textarea>')
    assert (link.url, link.visible_text) == ("https://example.net/a", None)


# --- Link text against target ----------------------------------------------------------------


@pytest.mark.parametrize(
    "text, url, mismatch",
    [
        ("www.example.com/account", "https://login.example.net/verify", True),
        ("example.com", "https://news.example.com/a", False),  # same organisation
        ("Sign in", "https://example.net/", False),  # no domain in the text
        ("https://example.com", "https://192.0.2.1/", True),
        (None, "https://example.net/", False),  # a link found as text has no visible text
    ],
)
def test_text_href_mismatch(text, url, mismatch):
    assert text_href_mismatch(Link(url, host_of(url), text)) is mismatch


def test_a_domain_split_by_inline_tags_is_still_read():
    [link] = html_links('<a href="https://example.net/">www.exam<b>ple</b>.com</a>')
    assert link.visible_text == "www.example.com"
    assert text_href_mismatch(link)


# --- Findings --------------------------------------------------------------------------------


def test_one_finding_per_url_and_the_mismatching_text_is_kept():
    body = (
        '<a href="https://example.net/a">Read more</a>'
        '<a href="https://example.net/a">www.example.com</a>'
        '<a href="https://example.org/b">b</a>'
    )
    found = url_findings(parse(html_email(body)))
    assert [f.defanged_url for f in found] == [
        "hxxps[://]example[.]net/a",
        "hxxps[://]example[.]org/b",
    ]
    assert found[0].text_href_mismatch
    assert found[0].visible_text == "www[.]example[.]com"


def test_the_number_of_findings_is_capped():
    body = " ".join(f"https://example.com/{n}" for n in range(MAX_LINKS + 50))
    assert len(url_findings(parse(text_email(body)))) == MAX_LINKS


def test_visible_text_is_cut_before_it_is_defanged():
    text = "a" * (MAX_TEXT - 3) + "example.com"
    [finding] = url_findings(parse(html_email(f'<a href="https://example.com/">{text}</a>')))
    assert finding.visible_text == "a" * (MAX_TEXT - 3) + "exa"


def test_the_same_link_in_the_text_and_html_parts_is_one_finding():
    raw = (
        "From: <a@example.com>\nSubject: t\nMIME-Version: 1.0\n"
        'Content-Type: multipart/alternative; boundary="b"\n\n'
        "--b\nContent-Type: text/plain\n\nGo to https://example.net/a\n"
        '--b\nContent-Type: text/html\n\n<a href="https://example.net/a">Go</a>\n--b--\n'
    ).replace("\n", "\r\n")
    [finding] = url_findings(parse(raw.encode()))
    assert finding.visible_text == "Go"


def test_a_long_body_is_read_in_linear_time():
    body = ("a" * 10_000 + " ") * 100 + "a." * 200_000
    start = time.monotonic()
    links(parse(text_email(body)))
    links(parse(html_email(f"<p>{body}</p>")))
    assert time.monotonic() - start < 5


# --- The task 8 check: no output path prints an un-defanged URL ------------------------------

_LIVE = re.compile(r"(?i)(?:https?|ftp)://|\b[a-z0-9-]+\.(?:com|net|org|example|test)\b")


def _corpus() -> list[Path]:
    paths = sorted((ROOT / "corpus").glob("public/**/*.eml"))
    paths += sorted((ROOT / "corpus").glob("synthetic/*.eml"))
    paths += sorted((ROOT / "corpus").glob("external/**/*.eml"))  # local only, never committed
    return paths


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def test_no_output_path_prints_an_undefanged_url():
    checked = 0
    for path in _corpus():
        email = parse(path.read_bytes())
        output = {
            "sender": sender_signals(email, WATCHLIST).model_dump(mode="json"),
            "urls": [f.model_dump(mode="json") for f in url_findings(email)],
        }
        for text in _strings(output):
            _check_defanged(text)  # raises on a live link
            assert not _LIVE.search(text), path.name
        assert not _LIVE.search(json.dumps(output, ensure_ascii=False)), path.name
        checked += 1
    assert checked >= 13  # the public and synthetic emails at least


# --- Review round 1 on PR #7 -----------------------------------------------------------------


@pytest.mark.parametrize(
    "href, url",
    [
        ("https:///example.net/a", "https://example.net/a"),  # extra slashes before the host
        ("https:\\\\example.net\\a", "https://example.net/a"),
        ("https:example.net/a", "https://example.net/a"),  # no slashes, no base
    ],
)
def test_special_scheme_authority_is_read_as_a_browser_reads_it(href, url):
    [link] = html_links(f'<a href="{href}">www.example.net</a>')
    assert (link.url, link.host) == (url, "example.net")
    assert not text_href_mismatch(link)


def test_relative_links_against_a_base_follow_the_standard():
    base = '<base href="https://example.com/d/">'
    found = html_links(
        base
        + '<a href="https:page">same scheme, no slashes</a>'
        + '<a href="\\\\example.net\\x">backslashes</a>'
        + '<a href="//[broken/x">broken address</a>'
    )
    assert [link.url for link in found] == [
        "https://example.com/d/page",  # read against the base
        "https://example.net/x",  # "\\" is "//" for a special scheme
    ]


def test_script_and_style_text_is_neither_link_text_nor_a_text_link():
    html = (
        '<a href="https://example.net/">Sign in<script>"www.example.com"</script></a>'
        "<style>.x{background:url(https://example.org/a)}</style>"
    )
    [link] = html_links(html)
    assert link.visible_text == "Sign in"
    assert not text_href_mismatch(link)


def test_signals_count_links_past_the_storage_cap(reserved_lists):
    # Anchors are read in order, so the last three come after the cap is full.
    body = "".join(f'<a href="https://example.com/{n}">{n}</a>' for n in range(MAX_LINKS))
    body += '<a href="https://example.org/">www.example.com</a>'
    body += '<a href="https://short.invalid/x">x</a>'
    body += '<a href="https://phish.sites.invalid/">files</a>'
    email = parse(html_email(f"<p>{body}</p>"))
    assert not any(f.text_href_mismatch or f.shortener for f in url_findings(email))
    assert len(url_findings(email)) == MAX_LINKS
    assert urls.check(email) == {
        "text_href_mismatch": True,
        "shortener": True,
        "free_hosting": True,
    }
