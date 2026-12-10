import hashlib
from importlib.resources import files
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from litir.parse import parse
from litir.sender import (
    Brand,
    check,
    impersonated_brand,
    load_watchlist,
    lookalike_of,
    sender_signals,
    skeleton,
)

ROOT = Path(__file__).resolve().parent.parent
# Reserved names only (D-135): ".invalid" and ".test" (RFC 6761), "example.com" (RFC 2606).
WATCHLIST = (
    Brand(name="PayPal", domains=["paypal.invalid"]),
    Brand(name="FedEx", domains=["fedex.invalid"]),
    Brand(name="Xylo", domains=["x.invalid"]),  # a one-letter domain name
    Brand(name="Acme", domains=["acme.invalid"]),  # a four-letter one
)


def email(headers: str) -> bytes:
    return (headers.replace("\n", "\r\n") + "Subject: t\r\n\r\nhi\r\n").encode()


def test_the_vendored_confusables_file_is_the_pinned_one():
    data = files("litir.data").joinpath("confusables.txt").read_bytes()
    assert hashlib.sha256(data).hexdigest() == (
        "6ed3ee967c9dfdf6677d563c9985182fbc50a2efb7d6059cd57b2e2ce18f5b92"
    )


@pytest.mark.parametrize(
    "fake, real",
    [
        ("paypa1", "paypal"),  # digit one for l
        ("pаypal", "paypal"),  # Cyrillic а
        ("g00gle", "google"),  # zeros for o, which map to a capital O
        ("rnicrosoft", "microsoft"),  # r n for m
        ("robínhood", "robinhood"),  # an accent
        ("PAYPAL", "paypal"),
        ("rnicrosoft", "Microsoft"),  # "M" folds to "m", which then maps to "rn"
    ],
)
def test_look_alike_spellings_share_a_skeleton(fake, real):
    assert skeleton(fake) == skeleton(real)


# The task 7 check: paypa1 and a punycode homoglyph are both caught.
@pytest.mark.parametrize(
    "domain",
    [
        "paypa1.invalid",
        "xn--pypal-4ve.invalid",  # "pаypal" with a Cyrillic а, as it arrives
        "paypal.test",  # the same name under another suffix
        "paypall.invalid",  # one letter added
        "pyapal.invalid",  # two letters swapped
        "secure-paypal.test",  # the brand as one hyphenated part
        "mail.paypa1.invalid",  # on a subdomain
    ],
)
def test_lookalikes_are_caught(domain):
    assert lookalike_of(domain, WATCHLIST) == "paypal.invalid"


def test_five_letters_is_long_enough_for_one_edit():
    assert lookalike_of("fedx.test", WATCHLIST) == "fedex.invalid"


@pytest.mark.parametrize(
    "domain",
    [
        "paypal.invalid",  # the real one
        "mail.paypal.invalid",  # a real subdomain
        "fedexfan.test",  # the name inside a longer word is not a hyphenated part
        "acne.test",  # one edit, but the name is shorter than five letters
        "paypalxx.test",  # two edits
        "x.test",  # a one-letter name is never compared
        "example.com",
        None,
    ],
)
def test_other_domains_are_not_lookalikes(domain):
    assert lookalike_of(domain, WATCHLIST) is None


def test_a_display_name_that_names_a_brand_from_another_domain():
    assert impersonated_brand("PayPal Support", "evil.test", WATCHLIST) == "PayPal"
    assert impersonated_brand("Pay-Pal Support", "evil.test", WATCHLIST) is None  # two words
    assert impersonated_brand("PayPaI Support", "evil.test", WATCHLIST) == "PayPal"  # capital I
    assert impersonated_brand("PAYPAL SUPPORT", "evil.test", WATCHLIST) == "PayPal"
    assert impersonated_brand("FEDEX", "evil.test", WATCHLIST) == "FedEx"
    microsoft = (Brand(name="Microsoft", domains=["microsoft.invalid"]),)
    assert impersonated_brand("MICROSOFT", "evil.test", microsoft) == "Microsoft"  # capital I
    assert impersonated_brand("Paypalooza", "evil.test", WATCHLIST) is None  # not a whole word
    assert impersonated_brand("PayPal Support", "mail.paypal.invalid", WATCHLIST) is None


def test_an_address_in_the_display_name():
    other = check(parse(email('From: "ceo@example.com" <ceo@example.org>\n')), WATCHLIST)
    assert other["name_address_differs"] is True
    same = check(parse(email('From: "ceo@example.org" <CEO@example.org>\n')), WATCHLIST)
    assert same["name_address_differs"] is False
    none = check(parse(email("From: Chief Executive <ceo@example.org>\n")), WATCHLIST)
    assert none["name_address_differs"] is None


@pytest.mark.parametrize(
    "header, expected",
    [
        ("Reply-To: a@example.org\n", True),
        ("Reply-To: a@help.example.com\n", False),  # the same organisation
        ("Reply-To: a@example.com, b@example.org\n", True),  # any one of several
        ("", None),  # no Reply-To
    ],
)
def test_reply_to_is_compared_by_organisational_domain(header, expected):
    raw = email("From: a@mail.example.com\n" + header)
    assert check(parse(raw), WATCHLIST)["reply_to_differs"] is expected


def test_a_null_return_path_is_not_a_mismatch():
    raw = email("Return-Path: <>\nFrom: a@example.com\n")
    assert check(parse(raw), WATCHLIST)["return_path_differs"] is None
    assert sender_signals(parse(raw), WATCHLIST).return_path is None


def test_nested_comments_do_not_crash():
    deep = "(" * 3000 + "x" + ")" * 3000
    raw = email(f"From: {deep} <a@example.com>\nReply-To: {deep} <b@example.org>\n")
    facts = check(parse(raw), WATCHLIST)
    assert facts["from_domain"] is None and facts["reply_to_differs"] is None


def test_the_verdict_section_is_defanged():
    raw = email(
        'Return-Path: <b@example.net>\nFrom: "PayPal" <a@paypa1.invalid>\nReply-To: c@example.org\n'
    )
    signals = sender_signals(parse(raw), WATCHLIST)
    assert signals.from_address == "a[@]paypa1[.]invalid"
    assert signals.lookalike_of == "paypal[.]invalid"
    assert signals.reply_to == "c[@]example[.]org"
    assert signals.mismatches == (
        "Reply-To domain differs from the From domain",
        "Return-Path domain differs from the From domain",
        "the display name names PayPal, not its domain",
    )


def test_free_text_in_the_sender_section_is_defanged():
    # Task 8 (D-142): a display name can carry a domain, and so can a brand name in a mismatch.
    brands = (Brand(name="Shop.example", domains=["shop.example"]),)
    raw = email('From: "Shop.example at www.shop.example" <a@example.net>\n')
    signals = sender_signals(parse(raw), brands)
    assert signals.display_name == "Shop[.]example at www[.]shop[.]example"
    assert signals.mismatches == ("the display name names Shop[.]example, not its domain",)


@pytest.mark.parametrize(
    "text",
    [
        "brands:\n  - name: PayPal\n    domains: [paypal]\n",  # no dot
        "brands:\n  - name: PayPal\n    name: Pay\n    domains: [paypal.invalid]\n",  # repeated key
        "brands:\n  - name: PayPal\n    domains: [paypal.invalid]\n    weight: 9\n",  # unknown key
        "brands: []\n",
    ],
)
def test_a_bad_watchlist_is_refused(tmp_path, text):
    path = tmp_path / "watchlist.yml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises((ValidationError, yaml.YAMLError)):
        load_watchlist(path)


def test_the_shipped_watchlist_loads():
    brands = load_watchlist(ROOT / "rules" / "watchlist.yml")
    assert {b.name for b in brands} >= {"PayPal", "FedEx"}


# --- Review round on PR #6 -------------------------------------------------------------------


@pytest.mark.parametrize(
    "header",
    [
        'From: "PayPal, Support" <a@paypa1.invalid>\n',
        "From: =?UTF-8?Q?PayPal=2C_Support?= <a@paypa1.invalid>\n",
        "From: =?UTF-8?B?UGF5UGFsIFN1cHBvcnQ=?= <a@paypa1.invalid>\n",  # "PayPal Support"
        "From: =?UTF-8?B?UGF5?= =?UTF-8?B?UGFs?= <a@paypa1.invalid>\n",  # one name in two words
    ],
)
def test_an_encoded_display_name_gives_the_same_facts_as_a_quoted_one(header):
    facts = check(parse(email(header)), WATCHLIST)
    assert facts["from_domain"] == "paypa1.invalid"
    assert facts["lookalike_of"] == "paypal.invalid"
    assert facts["impersonated_brand"] == "PayPal"


def test_an_at_sign_inside_an_encoded_name_does_not_hide_the_address():
    raw = email("From: =?UTF-8?Q?=22ceo@example.com=22?= <ceo@example.org>\n")
    facts = check(parse(raw), WATCHLIST)
    assert facts["from_domain"] == "example.org"
    assert facts["name_address_differs"] is True


def test_the_same_address_in_two_spellings_is_not_a_mismatch():
    raw = email('From: "ceo@exámple.test" <CEO@xn--exmple-qta.test>\n')
    assert check(parse(raw), WATCHLIST)["name_address_differs"] is False
    raw = email('From: "ceo@xn--exmple-qta.test" <ceo@EXÁMPLE.test>\n')  # Unicode in the address
    assert check(parse(raw), WATCHLIST)["name_address_differs"] is False
    raw = email('From: "ceo@exámple.test" <ceo@example.test>\n')
    assert check(parse(raw), WATCHLIST)["name_address_differs"] is True


def test_an_encoded_word_with_a_bad_charset_stays_as_sent():
    raw = email("From: =?x-unknown?Q?PayPal?= <a@example.com>\n")
    assert check(parse(raw), WATCHLIST)["from_domain"] == "example.com"


# --- Review round 2 on PR #6 -----------------------------------------------------------------


def test_an_invisible_character_does_not_hide_a_brand():
    assert impersonated_brand("Pay\u200bPal Support", "evil.test", WATCHLIST) == "PayPal"
    assert impersonated_brand("Pay\u00adPal\ufeff Support", "evil.test", WATCHLIST) == "PayPal"
    assert skeleton("pay pal") == "pay pal"  # an ordinary space stays


def test_a_long_display_name_is_scanned_in_linear_time():
    import time

    name = "a" * 1_000_000
    raw = email(f'From: "{name}" <a@example.com>\n')
    start = time.monotonic()
    check(parse(raw), WATCHLIST)
    assert time.monotonic() - start < 2  # the old search took minutes at this length


def test_addresses_are_found_inside_tokens():
    from litir.sender import _addresses_in

    assert _addresses_in('"ceo@example.com" (x@y)') == ["ceo@example.com"]
    assert _addresses_in("a@b@example.com") == ["b@example.com"]
    assert _addresses_in("no address here") == []
