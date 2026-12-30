import json
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from litir.verdict import Ioc, Verdict

HASH = "a" * 64
LIVE = "https://login.example.test/a.php"


def full_verdict() -> dict:
    """A verdict with every part filled, as JSON-ready data. Reserved names only (D-135)."""
    check = {"result": "pass", "detail": "example[.]com"}
    return {
        "message_id": HASH,
        "header_message_id": "<1[@]example[.]com>",
        "subject": "Your mailbox is almost full",
        "sent_at": "2026-12-10T09:00:00Z",
        "analysed_at": "2026-12-10T09:30:00Z",
        "engine_version": "0.1.0",
        "parse_limit": None,
        "score": 85,
        "label": "phishing",
        "rules_fired": [
            {
                "rule_id": "link_text_mismatch",
                "name": "Link text names another domain",
                "weight": 40,
                "reason": "The link text shows one domain and the href goes to another.",
                "attack_technique": "T1566.002",
            }
        ],
        "auth": {
            "spf": check,
            "dkim": {"result": "fail", "detail": "body hash did not verify"},
            "dmarc": {"result": "none", "detail": ""},
            "arc": {"result": "error", "detail": "DNS timeout"},
            "receiver_header": "mx[.]example[.]com; spf=pass",
        },
        "sender": {
            "from_address": "ceo[@]example[.]com",
            "display_name": "The CEO",
            "reply_to": "ceo[@]example[.]test",
            "return_path": None,
            "mismatches": ["reply_to"],
            "lookalike_of": "example[.]com",
            "domain_age_days": 3,
        },
        "urls": [
            {
                "defanged_url": "hxxps[://]login[.]example[.]test/a[.]php",
                "visible_text": "Sign in",
                "text_href_mismatch": True,
                "shortener": False,
                "free_hosting": True,
                "intel": [
                    {"source": "urlhaus", "checked_at": "2026-12-10T09:29:00Z", "result": "not listed"}
                ],
            }
        ],
        "attachments": [
            {
                "filename": "invoice[.]pdf[.]exe",
                "sha256": "b" * 64,
                "declared_type": "application/pdf",
                "real_type": "application/x-dosexec",
                "executable": True,
                "double_extension": True,
                "rtlo_filename": False,
                "type_mismatch": True,
                "macros": False,
                "yara_hits": [],
                "extracted_text_chars": 0,
                "archive_entries": [],
                "encrypted_archive": False,
                "scan_incomplete": False,
                "intel": [
                    {
                        "source": "virustotal",
                        "checked_at": "2026-12-10T09:29:00Z",
                        "result": "detected",
                        "detections": 12,
                    }
                ],
            }
        ],
        "iocs": [
            {"kind": "domain", "value": "login[.]example[.]test", "source_field": "urls[0]"},
            {"kind": "sha256", "value": "b" * 64, "source_field": "attachments[0]"},
        ],
    }


def with_change(path: list, value) -> str:
    data = full_verdict()
    target = data
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return json.dumps(data)


def test_verdict_round_trips_through_json():
    verdict = Verdict.model_validate_json(json.dumps(full_verdict()))
    again = Verdict.model_validate_json(verdict.model_dump_json())
    assert again == verdict
    assert again.analysed_at == datetime(2026, 12, 10, 9, 30, tzinfo=UTC)


def test_schema_is_available_for_the_ui_and_milestone_2():
    schema = Verdict.model_json_schema()
    assert schema["additionalProperties"] is False
    assert "message_id" in schema["required"]


@pytest.mark.parametrize(
    "path, value",
    [
        (["score"], "85"),            # strict: a string is not a number
        (["score"], 101),             # out of range
        (["urls", 0, "shortener"], "false"),
        (["label"], "malicious"),     # not one of the three labels
        (["message_id"], "<1@example.com>"),  # the key is the hash, not the header
        (["attachments", 0, "extracted_text_chars"], -1),
        (["analysed_at"], "2026-12-10T09:30:00"),        # no time zone
        (["analysed_at"], "2026-12-10T10:30:00+01:00"),  # not UTC
    ],
)
def test_wrong_values_are_rejected(path, value):
    with pytest.raises(ValidationError):
        Verdict.model_validate_json(with_change(path, value))


def test_unknown_field_is_rejected():
    data = full_verdict()
    data["sender"]["trusted"] = True
    with pytest.raises(ValidationError, match="unknown field"):
        Verdict.model_validate_json(json.dumps(data))


def test_verdict_cannot_change_after_it_is_built():
    verdict = Verdict.model_validate_json(json.dumps(full_verdict()))
    with pytest.raises(ValidationError):
        verdict.score = 0
    assert isinstance(verdict.iocs, tuple)


@pytest.mark.parametrize(
    "value",
    [
        LIVE,
        "login.example.test",
        "ceo@example.com",
        "login。example。test",  # an ideographic full stop still separates labels
        "hxxps://login[.]example[.]test",
        "https:[2001:db8::1]/a",  # no slashes, no dot: a browser still opens it
        "HTTPS:[2001:db8::1]",
        "ht\ttps:[2001:db8::1]",  # a browser removes the tab
        "javascript:alert(1)",
    ],
)
def test_live_values_are_rejected_without_being_printed(value):
    with pytest.raises(ValidationError) as caught:
        Ioc(kind="url", value=value, source_field="urls[0]")
    assert value not in str(caught.value)
    assert "not defanged" in str(caught.value)



# Task 8 (D-142): free text taken from the email is checked too, not only the URL fields.
@pytest.mark.parametrize(
    "path",
    [
        ["header_message_id"],
        ["subject"],
        ["auth", "dkim", "detail"],
        ["auth", "receiver_header"],
        ["sender", "display_name"],
        ["sender", "mismatches", 0],
        ["urls", 0, "visible_text"],
        ["attachments", 0, "filename"],
        ["attachments", 0, "declared_type"],
        ["attachments", 0, "archive_entries"],
    ],
)
def test_free_text_with_a_live_link_is_rejected(path):
    with pytest.raises(ValidationError, match="not defanged"):
        live = "Pay at example.com"
        Verdict.model_validate_json(with_change(path, [live] if path[-1] == "archive_entries" else live))


def test_defanged_ipv6_url_is_accepted():
    Ioc(kind="url", value="hxxps[://][2001:db8::1]/a", source_field="urls[0]")


def test_unknown_key_is_rejected_without_being_named():
    data = full_verdict()
    data["sender"][LIVE] = True
    with pytest.raises(ValidationError) as caught:
        Verdict.model_validate_json(json.dumps(data))
    text = str(caught.value)
    assert "unknown field" in text
    assert LIVE not in text and "login.example" not in text


def test_markers_do_not_join_into_a_scheme():
    Ioc(kind="url", value="java[.]script:x", source_field="urls[0]")  # "script:" is not live
    with pytest.raises(ValidationError):
        Ioc(kind="url", value="a[@]javascript:x", source_field="urls[0]")


# --- Second review round on PR #5 ------------------------------------------------------------


@pytest.mark.parametrize(
    "build",
    [
        lambda key: Ioc(kind="url", value="a[.]test", source_field="x", **{key: 1}),
        lambda key: Ioc.model_validate({"kind": "url", "value": "a[.]test", "source_field": "x", key: 1}),
        lambda key: Ioc.model_validate_json(
            json.dumps({"kind": "url", "value": "a[.]test", "source_field": "x", key: 1})
        ),
    ],
)
def test_every_way_in_withholds_the_unknown_name(build):
    with pytest.raises(ValidationError) as caught:
        build(LIVE)
    assert "unknown field" in str(caught.value)
    assert LIVE not in str(caught.value) and LIVE not in repr(caught.value.errors())
    assert caught.value.__context__ is None and caught.value.__cause__ is None


def test_a_built_model_has_no_extras_to_change():
    verdict = Verdict.model_validate_json(json.dumps(full_verdict()))
    assert verdict.model_extra is None
    assert Verdict.model_json_schema()["additionalProperties"] is False


@pytest.mark.parametrize("value", ["2001:db8::1", "x[.]test 2001:db8::5", "::ffff:c000:201"])
def test_a_raw_ipv6_address_is_not_defanged(value):
    with pytest.raises(ValidationError):
        Ioc(kind="ip", value=value, source_field="received[0]")


@pytest.mark.parametrize("value", ["2001[:]db8[:][:]1", "[2001:db8::1]"])
def test_a_defanged_or_bracketed_ipv6_address_is_accepted(value):
    Ioc(kind="ip", value=value, source_field="received[0]")


def test_defang_output_passes_the_check_for_ipv6():
    from litir.defang import defang

    for value in ("2001:db8::1", "::ffff:192.0.2.1", "from 2001:db8:5::5 via mx"):
        Ioc(kind="ip", value=defang(value), source_field="received[0]")


def test_an_address_behind_a_dot_is_defanged_and_passes_every_guard():
    # "x.::1": the dot hides the address from the first pass; its "[.]" marker exposes it.
    from litir.defang import defang
    from litir.parse import parse
    from litir.sender import sender_signals
    from litir.verdict import AuthCheck, AuthResults

    raw = b'From: "x.::1 and a.2001:db8::1" <a@example.com>\r\nSubject: t\r\n\r\nhi\r\n'
    signals = sender_signals(parse(raw), ())
    assert signals.display_name == "x[.][:][:]1 and a[.]2001[:]db8[:][:]1"
    check = AuthCheck(result="none", detail=defang("x.::1"))
    AuthResults(spf=check, dkim=check, dmarc=check, arc=check, receiver_header=defang("mx.::1"))


def test_defang_takes_linear_time_on_many_addresses():
    import time

    from litir.defang import defang

    start = time.monotonic()
    defang(":: " * 300_000)
    assert time.monotonic() - start < 3  # the old suffix copies took minutes at this length


def test_defang_output_always_passes_the_check():
    import random

    from litir.defang import defang
    from litir.verdict import _check_defanged

    rng = random.Random(7)
    for _ in range(20_000):
        value = "".join(rng.choice(".:@/af01[]hpts xX。") for _ in range(rng.randint(1, 14)))
        _check_defanged(defang(value))
