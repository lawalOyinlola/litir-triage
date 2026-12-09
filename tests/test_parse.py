"""Task 3 checks: the parser reads real samples, keeps defects as evidence, and stops at its limits."""

from pathlib import Path

import pytest

from litir.parse import parse

ROOT = Path(__file__).resolve().parent.parent
SUBLIME = ROOT / "corpus/public/sublime"
PHISHING_POT = ROOT / "corpus/external/phishing-pot"


def sublime_manifest() -> dict[str, str]:
    lines = (ROOT / "corpus/manifests/sublime.tsv").read_text().splitlines()
    return dict(line.split("\t") for line in lines if line and not line.startswith("#"))


@pytest.mark.parametrize("name", sorted(sublime_manifest()))
def test_sublime_samples_parse(name):
    raw = (SUBLIME / name).read_bytes()
    email = parse(raw)
    assert email.parsed
    assert email.sha256 == sublime_manifest()[name]   # the bytes on disk are the pinned ones
    assert email.header("From")
    assert email.text or email.html


def test_bec_sample_has_a_body_and_a_sender():
    email = parse((SUBLIME / "bec_ceo_impersonation.eml").read_bytes())
    assert email.parsed and email.limit_hit is None
    assert len(email.header("From")) == 1


def test_malformed_header_is_kept_as_evidence():
    raw = (
        b"From: \"CEO\" <<ceo@@example..com\r\n"
        b"To: staff@example.com\r\n"
        b"Subject: urgent\r\n"
        b"\r\n"
        b"Please buy gift cards.\r\n"
    )
    email = parse(raw)
    assert email.parsed                    # best effort: the email is still analysed
    assert any(d.startswith("header From") for d in email.defects)
    assert email.text == ["Please buy gift cards.\r\n"]


def test_unknown_charset_is_replaced_not_fatal():
    raw = (
        b"From: a@example.com\r\n"
        b"Content-Type: text/plain; charset=x-made-up\r\n"
        b"\r\n"
        b"caf\xe9\r\n"
    )
    email = parse(raw)
    assert "unknown charset 'x-made-up'" in email.defects
    assert email.text == ["caf�\r\n"]


def test_size_limit():
    email = parse(b"From: a@example.com\r\n\r\n" + b"x" * 100, max_bytes=50)
    assert not email.parsed and email.limit_hit == "size"
    assert email.headers == []             # nothing was parsed at all


def nested(levels: int) -> bytes:
    """An email wrapped inside another email, `levels` times."""
    raw = b"From: inner@example.com\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
    for _ in range(levels):
        raw = b"From: outer@example.com\r\nContent-Type: message/rfc822\r\n\r\n" + raw
    return raw


def test_depth_limit_keeps_headers_and_no_body():
    email = parse(nested(12), max_depth=10)
    assert not email.parsed and email.limit_hit == "depth"
    assert email.header("From") == ["outer@example.com"]
    assert email.text == [] and email.attachments == []


def test_depth_inside_the_limit_reaches_the_body():
    email = parse(nested(3))
    assert email.parsed and email.text == ["hello\r\n"]


def test_parts_limit():
    boundary = b"b"
    parts = b"".join(
        b"--" + boundary + b"\r\nContent-Type: text/plain\r\n\r\npart\r\n" for _ in range(30)
    )
    raw = (
        b"From: a@example.com\r\n"
        b"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n" + parts + b"--b--\r\n"
    )
    email = parse(raw, max_parts=20)
    assert not email.parsed and email.limit_hit == "parts"


@pytest.mark.skipif(not PHISHING_POT.exists(), reason="run scripts/fetch_corpus.py phishing-pot first")
def test_phishing_pot_sample_never_crashes():
    files = sorted(PHISHING_POT.glob("*.eml"))
    assert len(files) == 500
    results = [parse(f.read_bytes()) for f in files]
    assert all(r.parsed for r in results)  # nothing in the real sample is near the limits
