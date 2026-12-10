import shutil
import subprocess
from pathlib import Path

import dkim
import pytest

from litir.auth import (
    DnsTempError,
    FixedResolver,
    check_auth,
    organisational_domain,
    trusted_hop,
)
from litir.parse import parse
from litir.rules import evaluate, load_rules
from litir.signals import extract

ROOT = Path(__file__).resolve().parent.parent
TRUSTED = ("example.net",)  # the receiving side; reserved names only (D-135)

RECEIVED = (
    b"Return-Path: <bounce@example.com>\r\n"
    b"Received: by 2001:db8::1 with SMTP id a1; Thu, 10 Dec 2026 09:00:02 +0000\r\n"
    b"Received: from relay.example.net (relay.example.net. [198.51.100.7])\r\n"
    b"\tby mx.example.net with ESMTPS id b2; Thu, 10 Dec 2026 09:00:01 +0000\r\n"
    b"Received: from mail.example.com (mail.example.com. [192.0.2.10])\r\n"
    b"\tby relay.example.net with ESMTPS id c3; Thu, 10 Dec 2026 09:00:00 +0000\r\n"
    b"Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=example.com\r\n"
)
BODY_HEADERS = (
    b"From: Alice <alice@example.com>\r\n"
    b"To: bob@example.net\r\n"
    b"Subject: Invoice\r\n"
    b"Date: Thu, 10 Dec 2026 09:00:00 +0000\r\n"
    b"Message-ID: <1@example.com>\r\n"
    b"\r\n"
    b"Please pay invoice 42 by Friday.\r\n"
)


@pytest.fixture(scope="module")
def key(tmp_path_factory):
    """A throwaway RSA key made for this test run, so no private key is ever committed."""
    if not shutil.which("openssl"):
        pytest.skip("openssl is needed to make a test key")
    folder = tmp_path_factory.mktemp("dkim")
    private = folder / "private.pem"
    subprocess.run(["openssl", "genrsa", "-out", str(private), "2048"], check=True, capture_output=True)
    public = subprocess.run(
        ["openssl", "rsa", "-in", str(private), "-pubout"], check=True, capture_output=True
    ).stdout
    p = b"".join(line for line in public.splitlines() if not line.startswith(b"-----"))
    return private.read_bytes(), b"v=DKIM1; k=rsa; p=" + p


def records(key, extra=None):
    base = {
        ("s1._domainkey.example.com", "TXT"): [[key[1]]],
        ("example.com", "TXT"): [[b"v=spf1 ip4:192.0.2.0/24 -all"]],
        ("_dmarc.example.com", "TXT"): [[b"v=DMARC1; p=reject"]],
    }
    base.update(extra or {})
    return FixedResolver(base)


def signed(key, headers=BODY_HEADERS, domain=b"example.com") -> bytes:
    signature = dkim.sign(
        headers, b"s1", domain, key[0],
        include_headers=[b"from", b"to", b"subject", b"date", b"message-id"],
    )
    return RECEIVED + signature + headers


def run(raw, resolver):
    return check_auth(parse(raw), raw, resolver, TRUSTED)


def test_a_genuine_email_passes_everything(key):
    auth = run(signed(key), records(key))
    assert (auth.spf.result, auth.dkim.result, auth.dmarc.result) == ("pass", "pass", "pass")
    assert "192[.]0[.]2[.]10" in auth.spf.detail  # defanged
    assert "aligned via spf and dkim; p=reject" in auth.dmarc.detail
    assert auth.arc.result == "none"
    assert auth.receiver_header.startswith("mx[.]example[.]net;")  # defanged


# The task 6 check: a body changed after signing fails DKIM.
def test_a_body_changed_after_signing_fails_dkim(key):
    raw = signed(key).replace(b"invoice 42", b"invoice 43")
    auth = run(raw, records(key))
    assert auth.dkim.result == "fail"
    assert auth.dkim.detail == "fail d=example[.]com: body hash mismatch"
    assert auth.dmarc.result == "pass"  # SPF still passes and aligns


def test_changed_body_from_a_wrong_ip_fails_dmarc(key):
    raw = signed(key).replace(b"invoice 42", b"invoice 43").replace(b"192.0.2.10", b"203.0.113.9")
    auth = run(raw, records(key))
    assert (auth.spf.result, auth.dkim.result, auth.dmarc.result) == ("fail", "fail", "fail")
    assert "p=reject" in auth.dmarc.detail


def test_the_hop_is_where_mail_entered_the_trusted_hosts():
    hop = trusted_hop(parse(RECEIVED + BODY_HEADERS), TRUSTED)
    assert (hop.ip, hop.helo) == ("192.0.2.10", "mail.example.com")  # not the internal relay


def test_a_header_added_by_an_untrusted_host_breaks_the_chain():
    forged = b"Received: from x (x [192.0.2.10]) by mx.example.org; Thu, 10 Dec 2026\r\n"
    assert trusted_hop(parse(forged + BODY_HEADERS), TRUSTED) is None
    auth = run(forged + BODY_HEADERS, FixedResolver())
    assert auth.spf.result == "none"


def test_trusted_looking_headers_below_an_untrusted_one_are_ignored():
    # The sender can write any Received header below the point where mail really arrived.
    untrusted = b"Received: from x (x [203.0.113.5]) by mx.example.org; Thu, 10 Dec 2026\r\n"
    fake = b"Received: from mail.example.com ([192.0.2.10]) by mx.example.net; Thu, 10 Dec 2026\r\n"
    assert trusted_hop(parse(untrusted + fake + BODY_HEADERS), TRUSTED) is None


def test_dkim_from_the_parent_domain_aligns_in_relaxed_mode_only(key):
    headers = BODY_HEADERS.replace(b"alice@example.com", b"alice@mail.example.com")
    raw = signed(key, headers).replace(b"192.0.2.10", b"203.0.113.9")  # SPF fails
    relaxed = run(raw, records(key))
    assert relaxed.dmarc.result == "pass"  # the org record applies, and DKIM d=example.com aligns
    strict = run(raw, records(key, {("_dmarc.example.com", "TXT"): [[b"v=DMARC1; p=reject; sp=quarantine; adkim=s"]]}))
    assert strict.dmarc.result == "fail"
    assert "p=quarantine" in strict.dmarc.detail  # a subdomain takes sp=


def test_no_dmarc_record_and_two_records_both_mean_no_policy(key):
    none = run(signed(key), records(key, {("_dmarc.example.com", "TXT"): []}))
    assert none.dmarc.result == "none"
    two = records(key, {("_dmarc.example.com", "TXT"): [[b"v=DMARC1; p=none"], [b"v=DMARC1; p=reject"]]})
    assert run(signed(key), two).dmarc.result == "none"


def test_two_from_addresses_are_a_dmarc_error(key):
    raw = signed(key).replace(b"From: Alice <alice@example.com>", b"From: alice@example.com, eve@example.org")
    assert run(raw, records(key)).dmarc.result == "error"


class Down:
    def lookup(self, name, qtype):
        raise DnsTempError("Timeout")


def test_dns_failure_is_an_error_not_a_crash(key):
    auth = run(signed(key), Down())
    assert (auth.spf.result, auth.dkim.result, auth.dmarc.result) == ("error", "error", "error")


def test_arc_chain_verifies(key):
    raw = signed(key)
    arc = dkim.arc_sign(raw, b"s1", b"example.net", key[0], srv_id=b"mx.example.net")
    resolver = records(key, {("s1._domainkey.example.net", "TXT"): [[key[1]]]})
    auth = run(b"".join(arc) + raw, resolver)
    assert auth.arc.result == "pass"


def test_organisational_domain_uses_the_public_suffix_list():
    assert organisational_domain("mail.example.co.uk") == "example.co.uk"
    assert organisational_domain("a.b.example.com") == "example.com"


def test_auth_results_reach_the_rules(key):
    auth = run(signed(key), records(key))
    signals = extract(parse(signed(key)), auth)
    assert signals["auth.dmarc"] == "pass"
    assert evaluate(load_rules(ROOT / "rules"), signals) == ()


@pytest.mark.parametrize("path", sorted((ROOT / "corpus/public/sublime").glob("*.eml")), ids=lambda p: p.stem)
def test_corpus_emails_check_offline_without_crashing(path):
    raw = path.read_bytes()
    auth = check_auth(parse(raw), raw, FixedResolver(), TRUSTED)
    assert auth.dkim.result in ("pass", "fail", "none", "error")
