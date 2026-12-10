"""Task 3 checks: the parser reads real samples, keeps defects as evidence, and stops at its limits."""

from pathlib import Path

import pytest

import litir.parse as parse_module
from litir.parse import MAX_PARTS, parse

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


# Review fixes for PR #1. Each test is one hostile shape that the first parser got wrong.

HEAD = b"From: a@example.com\r\nSubject: t\r\nMIME-Version: 1.0\r\n"


def test_deep_nesting_stops_before_the_parser_recurses():
    # 1,000 levels in about 68 KB raised RecursionError inside the standard library.
    email = parse(nested(1000))
    assert not email.parsed and email.limit_hit == "parts"
    assert email.header("From") == ["outer@example.com"]   # headers kept, as for every limit
    assert email.text == [] and email.attachments == []


def test_wide_email_stops_before_it_is_built():
    raw = HEAD + b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n'
    raw += b"--B\r\n\r\nx\r\n" * 5000 + b"--B--\r\n"
    email = parse(raw)
    assert not email.parsed and email.limit_hit == "parts"


def test_part_budget_counts_each_part_once():
    # Three parts (the email, the b1 part, the b10 part) fit a budget of exactly three. The
    # parser's own check call on the factory is not counted, and "b1" does not split "b10".
    inner = b'Content-Type: multipart/mixed; boundary="b10"\r\n\r\n--b10\r\n\r\nx\r\n--b10--\r\n'
    raw = HEAD + b'Content-Type: multipart/mixed; boundary="b1"\r\n\r\n--b1\r\n' + inner + b"--b1--\r\n"
    email = parse(raw, max_parts=3)
    assert email.parsed and email.text == ["x"]   # the line break before a boundary belongs to it


def test_multipart_without_a_boundary_keeps_its_body():
    email = parse(HEAD + b"Content-Type: multipart/mixed\r\n\r\nclick here\r\n")
    assert email.parsed
    assert [a.payload for a in email.attachments] == [b"click here\r\n"]
    assert "part 1: NoBoundaryInMultipartDefect" in email.defects


def test_bad_base64_defect_is_kept():
    raw = HEAD + b"Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8=!!!x\r\n"
    assert "part 1: InvalidBase64CharactersDefect" in parse(raw).defects


def test_codec_that_is_not_a_text_encoding_is_not_fatal():
    email = parse(HEAD + b"Content-Type: text/plain; charset=base64\r\n\r\nhello\r\n")
    assert email.text == ["hello\r\n"]
    assert "unknown charset 'base64'" in email.defects


def test_attached_email_is_an_attachment_and_is_still_read():
    inner = b"From: <<bad@@example.invalid\r\nSubject: inner\r\n\r\ninner body\r\n"
    raw = (
        HEAD + b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n'
        b"--B\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n"
        b'--B\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename="invoice.eml"\r\n\r\n'
        + inner + b"--B--\r\n"
    )
    email = parse(raw)
    assert [(a.filename, a.content_type) for a in email.attachments] == [("invoice.eml", "message/rfc822")]
    assert b"inner body" in email.attachments[0].payload
    assert email.text == ["see attached", "inner body"]
    assert any(d.endswith("header From: InvalidHeaderDefect") for d in email.defects)


# Second review round (PR #2).

def test_delivery_status_blocks_count_as_parts():
    # The standard library makes one message per blank-line-separated block of a
    # message/delivery-status body, with no MIME boundary for a pre-scan to see.
    raw = HEAD + b"Content-Type: message/delivery-status\r\n\r\n" + b"Status: 5.0.0\r\n\r\n" * 5000
    email = parse(raw)
    assert not email.parsed and email.limit_hit == "parts"


def test_encoded_boundary_counts_as_parts():
    # An RFC 2231 boundary (boundary*=) is still a boundary to the parser.
    raw = HEAD + b"Content-Type: multipart/mixed; boundary*=us-ascii''B\r\n\r\n"
    raw += b"--B\r\n\r\nx\r\n" * 5000 + b"--B--\r\n"
    email = parse(raw)
    assert not email.parsed and email.limit_hit == "parts"


def test_boundary_text_in_a_body_is_just_text():
    raw = HEAD + b"Content-Type: text/plain\r\n\r\nboundary=" + b"A" * 1_000_000 + b"\r\n"
    email = parse(raw)
    assert email.parsed and email.text[0].startswith("boundary=AAA")


def test_attached_delivery_status_keeps_every_block():
    raw = (
        HEAD + b'Content-Type: multipart/report; report-type=delivery-status; boundary="R"\r\n\r\n'
        b"--R\r\nContent-Type: text/plain\r\n\r\nbounced\r\n"
        b'--R\r\nContent-Type: message/delivery-status\r\n'
        b'Content-Disposition: attachment; filename="status.txt"\r\n\r\n'
        b"Reporting-MTA: dns; mx.example.com\r\n\r\n"
        b"Final-Recipient: rfc822; bob@example.com\r\nAction: failed\r\nStatus: 5.1.1\r\n\r\n--R--\r\n"
    )
    email = parse(raw)
    [status] = email.attachments
    assert status.filename == "status.txt"
    assert b"Reporting-MTA" in status.payload and b"Final-Recipient" in status.payload
    assert b"Status: 5.1.1" in status.payload


def wide(parts: int) -> bytes:
    return HEAD + b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n' + b"--B\r\n\r\nx\r\n" * parts + b"--B--\r\n"


@pytest.mark.parametrize("raw", [
    pytest.param(wide(5000), id="wide"),
    pytest.param(nested(1000), id="deep"),
    pytest.param(HEAD + b"Content-Type: message/delivery-status\r\n\r\n" + b"Status: 5.0.0\r\n\r\n" * 5000,
                 id="delivery-status"),
    pytest.param(HEAD + b"Content-Type: multipart/mixed; boundary*=us-ascii''B\r\n\r\n"
                 + b"--B\r\n\r\nx\r\n" * 5000 + b"--B--\r\n", id="encoded-boundary"),
])
def test_construction_stops_at_the_part_budget(monkeypatch, raw):
    # The result alone cannot tell "stopped at part 201" from "built 5,000 parts, then said no".
    # Count the messages the parser's factory really made.
    built = []

    class CountingBudget(parse_module._PartBudget):
        def __call__(self, *args, **kwargs):
            message = super().__call__(*args, **kwargs)
            built.append(message)
            return message

    monkeypatch.setattr(parse_module, "_PartBudget", CountingBudget)
    email = parse(raw)
    assert not email.parsed and email.limit_hit == "parts"
    # The parser's signature check makes one message, then the email and its parts make 200.
    # Part 201 raises before it exists. The headers-only fallback uses a plain parser, not this
    # factory, so it adds nothing here.
    assert len(built) == 1 + MAX_PARTS
