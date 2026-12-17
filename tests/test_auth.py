import shutil
import subprocess
from pathlib import Path

import dkim
import pytest

from litir.analyze import Engine, analyze
from litir.auth import (
    DnsTempError,
    FixedResolver,
    check_auth,
    organisational_domain,
    trusted_hop,
)
from litir.parse import MAX_BYTES, parse
from litir.rules import evaluate, load_rules
from litir.signals import extract

ROOT = Path(__file__).resolve().parent.parent
TRUSTED = ("example.net",)  # the receiving side; reserved names only (D-135)
NETWORKS = ("198.51.100.0/24", "2001:db8::1/128")  # the receiver's own hosts, known by address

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
    return check_auth(parse(raw), raw, resolver, TRUSTED, NETWORKS)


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
    hop = trusted_hop(parse(RECEIVED + BODY_HEADERS), TRUSTED, NETWORKS)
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


def test_no_dmarc_record_means_no_policy(key):
    none = run(signed(key), records(key, {("_dmarc.example.com", "TXT"): []}))
    assert none.dmarc.result == "none"


def test_two_records_on_a_subdomain_stop_discovery_before_the_parent(key):
    headers = BODY_HEADERS.replace(b"alice@example.com", b"alice@mail.example.com")
    two = {("_dmarc.mail.example.com", "TXT"): [[b"v=DMARC1; p=none"], [b"v=DMARC1; p=reject"]]}
    auth = run(signed(key, headers), records(key, two))  # the parent has p=reject
    assert auth.dmarc.result == "none"
    assert "more than one DMARC record" in auth.dmarc.detail


def test_two_from_addresses_are_a_dmarc_error(key):
    raw = signed(key).replace(b"From: Alice <alice@example.com>", b"From: alice@example.com, eve@example.org")
    assert run(raw, records(key)).dmarc.result == "error"


class Down:
    def lookup(self, name, qtype, timeout=None):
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



# --- Review round on PR #5 -------------------------------------------------------------------

UNSIGNED = RECEIVED + BODY_HEADERS


def hop_of(header: bytes, networks=NETWORKS):
    return trusted_hop(parse(header + BODY_HEADERS), TRUSTED, networks)


def test_an_ip_given_as_the_helo_name_is_not_the_connection():
    hop = hop_of(b"Received: from [192.0.2.10] (evil.example.org [203.0.113.5]) by mx.example.net; x\r\n")
    assert hop.ip == "203.0.113.5"  # what the receiver saw, not what the sender said


def test_a_trusted_looking_helo_does_not_make_a_hop_internal():
    header = (
        b"Received: from relay.example.net (evil.example.org [203.0.113.5]) by mx.example.net; x\r\n"
        b"Received: from mail.example.com ([192.0.2.10]) by relay.example.net; x\r\n"
    )
    assert hop_of(header).ip == "203.0.113.5"


@pytest.mark.parametrize(
    "header",
    [
        b"Received: from mail.example.com by mx.example.net; x\r\n",  # no address at all
        b"Received: from mail.example.com ([192.0.2.10] [203.0.113.5]) by mx.example.net; x\r\n",
    ],
)
def test_a_missing_or_ambiguous_address_gives_no_hop(header):
    assert hop_of(header) is None


def test_bare_ipv6_and_exim_helo_formats():
    microsoft = b"Received: from x.example.com (2001:db8:5::5) by mx.example.net; x\r\n"
    assert hop_of(microsoft).ip == "2001:db8:5::5"
    exim = b"Received: from x.example.com ([192.0.2.10] helo=[203.0.113.9]) by mx.example.net; x\r\n"
    assert hop_of(exim).ip == "192.0.2.10"  # the helo= value is the sender's word


def test_a_private_address_is_an_internal_relay_without_configuration():
    header = (
        b"Received: from relay (relay [10.1.2.3]) by mx.example.net; x\r\n"
        b"Received: from mail.example.com ([192.0.2.10]) by relay.example.net; x\r\n"
    )
    assert hop_of(header, networks=()).ip == "192.0.2.10"


def test_a_header_without_an_authserv_id_is_skipped():
    raw = (
        b"Authentication-Results: ; spf=pass\r\n"
        b"Authentication-Results: mx.example.net; dkim=pass\r\n" + BODY_HEADERS
    )
    auth = run(raw, FixedResolver())
    assert auth.receiver_header.startswith("mx[.]example[.]net; dkim=pass")


@pytest.mark.parametrize(
    "record, expected",
    [
        (b"v=DMARC1; p=bogus", ("none", "no valid policy")),  # invalid, no reports: no DMARC
        (b"v=DMARC1; p=bogus; rua=mailto:d@example.com", ("pass", "p=none")),  # treated as p=none
        (b"v=DMARC1; p=none", ("pass", "p=none")),  # a published p=none stays
    ],
)
def test_an_invalid_policy_is_not_read_as_none(key, record, expected):
    auth = run(signed(key), records(key, {("_dmarc.example.com", "TXT"): [[record]]}))
    assert auth.dmarc.result == expected[0] and expected[1] in auth.dmarc.detail


class KeyDown(FixedResolver):
    def lookup(self, name, qtype, timeout=None):
        if "_domainkey" in name:
            raise DnsTempError("Timeout")
        return super().lookup(name, qtype)


def test_dmarc_is_an_error_when_a_temporary_failure_stops_the_decision(key):
    raw = signed(key).replace(b"192.0.2.10", b"203.0.113.9")  # SPF fails for good
    auth = run(raw, KeyDown(records(key).records))
    assert (auth.spf.result, auth.dkim.result, auth.dmarc.result) == ("fail", "error", "error")


def test_dmarc_still_passes_when_the_other_check_aligns(key):
    auth = run(signed(key), KeyDown(records(key).records))  # DKIM cannot finish, SPF passes
    assert auth.dmarc.result == "pass" and "aligned via spf" in auth.dmarc.detail


def test_a_null_return_path_aligns_the_helo_domain():
    raw = UNSIGNED.replace(b"Return-Path: <bounce@example.com>", b"Return-Path: <>")
    resolver = FixedResolver({
        ("mail.example.com", "TXT"): [[b"v=spf1 ip4:192.0.2.0/24 -all"]],
        ("_dmarc.example.com", "TXT"): [[b"v=DMARC1; p=reject"]],
    })
    auth = run(raw, resolver)
    assert auth.spf.result == "pass" and "mail[.]example[.]com" in auth.spf.detail
    assert auth.dmarc.result == "pass"


def test_a_utf8_from_domain_is_looked_up_in_punycode():
    raw = RECEIVED + "From: alice@exámple.test\r\nSubject: t\r\n\r\nhi\r\n".encode()
    resolver = FixedResolver({("_dmarc.xn--exmple-qta.test", "TXT"): [[b"v=DMARC1; p=reject"]]})
    assert run(raw, resolver).dmarc.result == "fail"  # found the record, nothing aligned


def test_nested_comments_in_from_and_return_path_do_not_crash():
    deep = b"(" * 3000 + b"x" + b")" * 3000
    raw = (
        b"Return-Path: " + deep + b" <bounce@example.com>\r\n"
        b"From: " + deep + b" <alice@example.com>\r\nSubject: t\r\n\r\nhi\r\n"
    )
    auth = run(raw, FixedResolver())
    assert auth.dmarc.result == "error" and "nested too deep" in auth.dmarc.detail


def test_dkim_work_is_bounded_and_unchecked_signatures_are_reported(key):
    raw = BODY_HEADERS
    for _ in range(12):
        raw = dkim.sign(raw, b"gone", b"example.com", key[0], include_headers=[b"from"]) + raw
    auth = run(raw, records(key))  # selector "gone" has no key, so none can pass
    assert auth.dkim.result == "error"
    assert "2 not checked" in auth.dkim.detail


def test_an_ed25519_signature_verifies(key):
    nacl = pytest.importorskip("nacl.signing")
    import base64

    signing = nacl.SigningKey.generate()
    private = base64.b64encode(bytes(signing))
    public = base64.b64encode(bytes(signing.verify_key))
    signature = dkim.sign(
        BODY_HEADERS, b"ed", b"example.com", private,
        signature_algorithm=b"ed25519-sha256", include_headers=[b"from", b"subject"],
    )
    resolver = records(key, {("ed._domainkey.example.com", "TXT"): [[b"v=DKIM1; k=ed25519; p=" + public]]})
    auth = run(RECEIVED + signature + BODY_HEADERS, resolver)
    assert auth.dkim.result == "pass"


def test_a_name_dns_cannot_hold_has_no_records():
    from litir.auth import LiveResolver

    assert LiveResolver().lookup("a" * 64 + ".example", "TXT") == []  # fails before any network


def test_concurrent_checks_keep_their_own_resolver():
    """Force the overlap: check B swaps in its resolver while check A is between two lookups."""
    import threading

    b_started, a_done = threading.Event(), threading.Event()

    class A(FixedResolver):
        def lookup(self, name, qtype, timeout=None):
            if name == "example.com":
                b_started.wait(0.5)  # without the lock, B's resolver is in place after this
            return super().lookup(name, qtype)

    class B(FixedResolver):
        def lookup(self, name, qtype, timeout=None):
            b_started.set()
            a_done.wait(0.5)  # stay active while A looks up its include
            return super().lookup(name, qtype)

    resolver_a = A({
        ("example.com", "TXT"): [[b"v=spf1 include:inc.example.com -all"]],
        ("inc.example.com", "TXT"): [[b"v=spf1 ip4:192.0.2.0/24 -all"]],
    })
    resolver_b = B({("example.com", "TXT"): [[b"v=spf1 -all"]], ("inc.example.com", "TXT"): [[b"v=spf1 -all"]]})
    results = {}

    def check(label, resolver):
        results[label] = run(UNSIGNED, resolver).spf.result
        if label == "a":
            a_done.set()

    first = threading.Thread(target=check, args=("a", resolver_a))
    second = threading.Thread(target=check, args=("b", resolver_b))
    first.start()
    second.start()
    first.join()
    second.join()
    assert results == {"a": "pass", "b": "fail"}


# --- Second review round on PR #5 ------------------------------------------------------------


def test_a_receiver_only_trace_from_an_untrusted_host_gives_no_hop():
    forged = b"Received: by evil.example.org with SMTP id z9; x\r\n"
    assert hop_of(forged + RECEIVED.split(b"\r\n", 1)[1]) is None


def test_a_by_clause_inside_a_comment_does_not_count():
    header = b"Received: from mail.example.com (seen by mx.example.net [192.0.2.10]) by evil.example.org; x\r\n"
    assert hop_of(header) is None


def test_exim_without_reverse_dns_records_the_leading_literal():
    hop = hop_of(b"Received: from [192.0.2.10] (helo=mail.example.com) by mx.example.net; x\r\n")
    assert (hop.ip, hop.helo) == ("192.0.2.10", "mail.example.com")


def test_exim_helo_value_is_the_hop_helo():
    hop = hop_of(b"Received: from host.example.com ([192.0.2.10] helo=mail.example.com) by mx.example.net; x\r\n")
    assert hop.helo == "mail.example.com"


def test_a_missing_return_path_is_not_the_null_path():
    raw = UNSIGNED.replace(b"Return-Path: <bounce@example.com>\r\n", b"")
    resolver = FixedResolver({
        ("mail.example.com", "TXT"): [[b"v=spf1 ip4:192.0.2.0/24 -all"]],
        ("_dmarc.example.com", "TXT"): [[b"v=DMARC1; p=reject"]],
    })
    auth = run(raw, resolver)
    assert auth.spf.result == "none" and "no readable Return-Path" in auth.spf.detail
    assert auth.dmarc.result == "fail"  # the HELO domain is not aligned for a missing path


class Slow(FixedResolver):
    def __init__(self, records, delay):
        super().__init__(records)
        self.delay, self.timeouts = delay, []

    def lookup(self, name, qtype, timeout=None):
        import time

        self.timeouts.append((name, timeout))
        time.sleep(self.delay)
        return super().lookup(name, qtype)


def test_a_dkim_result_after_the_time_limit_is_not_used(key, monkeypatch):
    monkeypatch.setattr("litir.auth.DKIM_TOTAL_TIME", 0.02)
    resolver = Slow(records(key).records, 0.05)
    auth = run(signed(key), resolver)
    assert auth.dkim.result == "error" and "after the time limit" in auth.dkim.detail
    keys = [t for name, t in resolver.timeouts if "_domainkey" in name]
    assert keys and all(t is not None and t <= 0.02 for t in keys)  # only the budget left


def test_an_spf_answer_after_its_timeout_is_a_temporary_error(key, monkeypatch):
    monkeypatch.setattr("litir.auth.DNS_TIMEOUT", 0.01)
    auth = run(UNSIGNED, Slow(records(key).records, 0.05))
    assert auth.spf.result == "error"


def test_spf_does_not_wait_for_ever_on_the_lock(monkeypatch):
    from litir import auth as module

    monkeypatch.setattr(module, "SPF_TOTAL_TIME", 0.01)
    with module._SPF_LOCK:
        result = run(UNSIGNED, FixedResolver())
    assert result.spf.result == "error" and "lock" in result.spf.detail


def test_dns_failure_details_hold_no_raw_name(key):
    class Leaky(FixedResolver):
        def lookup(self, name, qtype, timeout=None):
            raise DnsTempError("no answer for evil.example.org")

    auth = run(signed(key), Leaky())
    for check in (auth.spf, auth.dkim, auth.dmarc):
        assert "evil.example.org" not in check.detail


@pytest.mark.parametrize(
    "record, expected",
    [
        (b"v=DMARC10; p=reject", "none"),  # not version 1
        (b"v=DMARC1; p=bogus; rua=nonsense", "none"),  # no valid reporting URI, so no DMARC
    ],
)
def test_a_record_that_is_not_dmarc1_or_has_no_valid_uri_gives_no_policy(key, record, expected):
    raw = signed(key).replace(b"invoice 42", b"invoice 43").replace(b"192.0.2.10", b"203.0.113.9")
    auth = run(raw, records(key, {("_dmarc.example.com", "TXT"): [[record]]}))
    assert auth.dmarc.result == expected


def test_the_invalid_policy_fallback_aligns_in_relaxed_mode(key):
    headers = BODY_HEADERS.replace(b"alice@example.com", b"alice@mail.example.com")
    raw = signed(key, headers)  # DKIM d=example.com; From mail.example.com
    record = b"v=DMARC1; p=bogus; adkim=s; aspf=s; rua=mailto:d@example.com"
    auth = run(raw, records(key, {("_dmarc.example.com", "TXT"): [[record]]}))
    assert auth.dmarc.result == "pass"  # the record counts as only "v=DMARC1; p=none"


def arc_set(instance: int) -> bytes:
    return (
        f"ARC-Seal: i={instance}; a=rsa-sha256; cv=none; d=example.com; s=arc; t=1; b=AAAA\r\n"
        f"ARC-Message-Signature: i={instance}; a=rsa-sha256; d=example.com; s=arc; h=from; bh=AAAA; b=AAAA\r\n"
        f"ARC-Authentication-Results: i={instance}; mx.example.net; spf=pass\r\n"
    ).encode()


def test_more_than_fifty_arc_sets_fail_before_any_lookup():
    class Counting(FixedResolver):
        calls = 0

        def lookup(self, name, qtype, timeout=None):
            Counting.calls += 1 if "arc._domainkey" in name else 0
            return super().lookup(name, qtype)

    raw = b"".join(arc_set(i) for i in range(51, 0, -1)) + BODY_HEADERS
    auth = run(raw, Counting())
    assert auth.arc.result == "fail" and "51 ARC sets" in auth.arc.detail
    assert Counting.calls == 0


def test_an_arc_key_lookup_failure_is_an_error():
    class ArcDown(FixedResolver):
        def lookup(self, name, qtype, timeout=None):
            if "_domainkey" in name:
                raise DnsTempError("Timeout")
            return super().lookup(name, qtype)

    raw = arc_set(1) + BODY_HEADERS
    assert run(raw, ArcDown()).arc.result == "error"


def test_an_ipv6_connection_address_is_defanged_in_the_spf_detail():
    header = b"Return-Path: <bounce@example.com>\r\nReceived: from x.example.com (2001:db8:5::5) by mx.example.net; x\r\n"
    resolver = FixedResolver({("example.com", "TXT"): [[b"v=spf1 ip6:2001:db8:5::/48 -all"]]})
    auth = run(header + BODY_HEADERS, resolver)
    assert auth.spf.result == "pass"
    assert "2001[:]db8[:]5[:][:]5" in auth.spf.detail and "2001:db8" not in auth.spf.detail


def test_a_cut_body_is_not_checked_for_dkim_or_arc(key):
    # The CLI reads one byte past the parse limit; the rest of the file is never read.
    raw = signed(key, BODY_HEADERS + b"x" * MAX_BYTES)[: MAX_BYTES + 1]
    assert run(raw, records(key)).dkim.detail == "fail d=example[.]com: body hash mismatch"  # cut
    verdict = analyze(raw, Engine.from_folder(ROOT / "rules", resolver=records(key)))
    assert (verdict.auth.dkim.result, verdict.auth.arc.result) == ("error", "error")
    assert verdict.auth.dkim.detail == "not checked: the email is past the size limit"
    assert verdict.auth.dmarc.result == "error"  # unparsed, so no From address to align
    assert "email-parse-limit" in {hit.rule_id for hit in verdict.rules_fired}


def test_a_whole_body_is_still_checked(key):
    auth = check_auth(parse(signed(key)), signed(key), records(key), TRUSTED, NETWORKS, True)
    assert auth.dkim.result == "pass"

