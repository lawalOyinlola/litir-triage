from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from litir.attachments import load_yara
from litir.defang import defang
from litir.intel import FixedIntel
from litir.parse import parse
from litir.rdap import FixedRdap, domain_age_days
from litir.rules import (
    Bands,
    Rule,
    evaluate,
    load_bands,
    load_rules,
    score,
)
from litir.safeyaml import _SafeUniqueLoader
from litir.sender import load_watchlist
from litir.signals import extract
from litir.verdict import IntelResult, Ioc

ROOT = Path(__file__).resolve().parent.parent
RULES = load_rules(ROOT / "rules")
BANDS = load_bands(ROOT / "rules")
WATCHLIST = load_watchlist(ROOT / "rules" / "watchlist.yml")
YARA = load_yara(ROOT / "rules" / "yara")
HEAD = b"Subject: t\r\nMIME-Version: 1.0\r\n"


# Rule tests never make a live lookup: RDAP answers are fixed, and "now" is the test date.
NOW = datetime(2026, 12, 10, tzinfo=UTC)
RDAP = FixedRdap({
    "new-domain.test": datetime(2026, 12, 1, tzinfo=UTC),
    "example.com": datetime(1995, 8, 14, tzinfo=UTC),
})



def _says(source: str, result: str, detections: int | None = None) -> IntelResult:
    return IntelResult(source=source, checked_at=NOW, result=result, detections=detections)


# Intel answers are fixed too, for the links in the synthetic emails.
INTEL = FixedIntel({
    ("url", "https://files.example.org/invoice/download"): (
        _says("urlhaus", "listed"), _says("virustotal", "detected", 12)
    ),
    ("url", "https://docs.example.org/statement"): (
        _says("urlhaus", "not listed"), _says("virustotal", "detected", 2)
    ),
    ("url", "https://news.example.com/december"): (  # link_text_matches.eml
        _says("urlhaus", "not listed"), _says("virustotal", "no detections", 0)
    ),
})


def fired(path: str) -> set[str]:
    email = parse((ROOT / path).read_bytes())
    age = domain_age_days(extract(email)["sender.from_domain"], RDAP, NOW)
    signals = extract(
        email, watchlist=WATCHLIST, domain_age_days=age, yara_rules=YARA, intel=INTEL
    )
    return {hit.rule_id for hit in evaluate(RULES, signals)}


def test_rules_load():
    assert RULES, "no rules in rules/"
    assert len({rule.id for rule in RULES}) == len(RULES)


# The task 5 check: each rule fires on its positive emails and stays quiet on its negative ones.
@pytest.mark.parametrize(
    "rule, path", [(r, p) for r in RULES for p in r.tests.fires], ids=lambda x: getattr(x, "id", x)
)
def test_rule_fires_on_its_positive_email(rule, path):
    assert rule.id in fired(path)


@pytest.mark.parametrize(
    "rule, path", [(r, p) for r in RULES for p in r.tests.quiet], ids=lambda x: getattr(x, "id", x)
)
def test_rule_stays_quiet_on_its_negative_email(rule, path):
    assert rule.id not in fired(path)


def test_unicode_sender_domain_is_compared_as_punycode():
    # A raw UTF-8 domain (SMTPUTF8) under the reserved .test name (D-135).
    raw = "From: a@exámple.test\r\n".encode() + HEAD + b"\r\nhi\r\n"
    assert extract(parse(raw))["sender.from_domain"] == "xn--exmple-qta.test"


def test_one_bad_label_does_not_stop_the_others_converting():
    # The middle label is too long for IDNA; the first must still become punycode.
    raw = ("From: a@exámple.á" + "a" * 70 + ".test\r\n").encode() + HEAD + b"\r\nhi\r\n"
    domain = extract(parse(raw))["sender.from_domain"]
    assert domain.startswith("xn--exmple-qta.")
    assert "sender-punycode-domain" in {h.rule_id for h in evaluate(RULES, {"sender.from_domain": domain})}


@pytest.mark.parametrize(
    "domain, fires",
    [("xn--exmple-qta.test", True), ("mail.xn--exmple-qta.test", True), ("abxn--c.example.com", False)],
)
def test_punycode_rule_matches_only_at_a_label_start(domain, fires):
    hits = {h.rule_id for h in evaluate(RULES, {"sender.from_domain": domain})}
    assert ("sender-punycode-domain" in hits) is fires


def test_missing_or_malformed_from_gives_no_domain():
    assert extract(parse(HEAD + b"\r\nhi\r\n"))["sender.from_domain"] is None
    raw = b'From: "CEO" <<ceo@@example..com\r\n' + HEAD + b"\r\nhi\r\n"
    assert extract(parse(raw))["sender.from_domain"] is None


def test_evidence_in_the_reason_is_defanged():
    hits = evaluate(RULES, {"sender.from_domain": "xn--exmple-qta.test"})
    (hit,) = [h for h in hits if h.rule_id == "sender-punycode-domain"]
    assert "xn--exmple-qta[.]test" in hit.reason
    assert "xn--exmple-qta.test" not in hit.reason


def rule_with(**changes) -> dict:
    data = {
        "id": "x",
        "name": "x",
        "description": "x",
        "reason": "x.",
        "weight": 10,
        "attack_technique": "T1566",
        "when": {"field": "sender.from_domain", "op": "equals", "value": "example.com"},
        "tests": {"fires": ["corpus/a.eml"], "quiet": ["corpus/b.eml"]},
    }
    data.update(changes)
    return data


def test_a_valid_rule_loads():
    Rule.model_validate(rule_with())


@pytest.mark.parametrize(
    "changes",
    [
        {"when": {"field": "sender.from_domian", "op": "equals", "value": "a"}},  # typo in field
        {"when": {"field": "sender.from_domain", "op": "regex", "value": ".*"}},  # no regex
        {"when": {"field": "sender.from_domain", "op": "in", "value": "a"}},  # in needs a list
        {"when": {"field": "sender.from_domain", "op": "gt", "value": 3}},  # not a number field
        {"when": {"field": "sender.from_domain", "op": "exists", "value": "yes"}},
        {"when": {"all": []}},
        {"weight": 0},
        {"weight": 101},
        {"weight": "30"},  # strict: a string is not a weight
        {"attack_technique": "T1059"},
        {"id": "Has Spaces"},
        {"tests": {"fires": ["../secrets.eml"], "quiet": ["corpus/b.eml"]}},
        {"tests": {"fires": ["/etc/passwd"], "quiet": ["corpus/b.eml"]}},
        {"tests": {"fires": ["corpus/../../x.eml"], "quiet": ["corpus/b.eml"]}},
        {"tests": {"fires": ["corpus/a.eml"], "quiet": []}},
        {"severity": "high"},  # unknown key
    ],
)
def test_a_bad_rule_is_refused(changes):
    with pytest.raises(ValidationError):
        Rule.model_validate(rule_with(**changes))


def test_rule_file_cannot_repeat_a_key(tmp_path):
    (tmp_path / "x.yml").write_text(yaml.safe_dump(rule_with()) + "weight: 99\n")
    with pytest.raises(yaml.constructor.ConstructorError, match="duplicate key 'weight'"):
        load_rules(tmp_path)


def test_bands_cannot_repeat_a_key(tmp_path):
    (tmp_path / "bands.yml").write_text("clean: 0\nsuspicious: 30\nphishing: 70\nphishing: 99\n")
    with pytest.raises(yaml.constructor.ConstructorError, match="duplicate key"):
        load_bands(tmp_path)


def test_rule_file_cannot_build_python_objects(tmp_path):
    (tmp_path / "evil.yml").write_text("id: !!python/object/apply:os.system ['echo pwned']\n")
    with pytest.raises(yaml.constructor.ConstructorError):
        load_rules(tmp_path)


def test_rule_id_must_match_its_file_name(tmp_path):
    (tmp_path / "other-name.yml").write_text(yaml.safe_dump(rule_with()))
    with pytest.raises(ValueError, match="must match the file name"):
        load_rules(tmp_path)


@pytest.mark.parametrize(
    "when, signals, expected",
    [
        ({"all": [{"field": "sender.from_domain", "op": "ends_with", "value": ".test"},
                  {"field": "sender.from_domain", "op": "starts_with", "value": "a"}]},
         {"sender.from_domain": "a.test"}, True),
        ({"all": [{"field": "sender.from_domain", "op": "ends_with", "value": ".test"},
                  {"field": "sender.from_domain", "op": "starts_with", "value": "b"}]},
         {"sender.from_domain": "a.test"}, False),
        ({"any": [{"field": "sender.from_domain", "op": "in", "value": ["x.test", "a.test"]},
                  {"field": "sender.from_domain", "op": "equals", "value": "z"}]},
         {"sender.from_domain": "a.test"}, True),
        ({"not": {"field": "sender.from_domain", "op": "contains", "value": "xn--"}},
         {"sender.from_domain": "a.test"}, True),
        ({"field": "sender.from_domain", "op": "exists", "value": False},
         {"sender.from_domain": None}, True),
        ({"field": "sender.from_domain", "op": "contains", "value": "a"},
         {"sender.from_domain": None}, False),  # a missing field matches nothing but "exists"
    ],
)
def test_conditions_combine(when, signals, expected):
    rule = Rule.model_validate(rule_with(when=when))
    assert bool(evaluate((rule,), signals)) is expected


def hits(*weights: int):
    rule = Rule.model_validate(rule_with())
    return tuple(evaluate((rule.model_copy(update={"weight": w}),), {"sender.from_domain": "example.com"})[0]
                 for w in weights)


@pytest.mark.parametrize(
    "weights, expected",
    [((), (0, "clean")), ((29,), (29, "clean")), ((30,), (30, "suspicious")),
     ((69,), (69, "suspicious")), ((70,), (70, "phishing")), ((60, 60), (100, "phishing"))],
)
def test_score_bands(weights, expected):
    assert score(hits(*weights), BANDS) == expected


@pytest.mark.parametrize(
    "bands", [{"clean": 1, "suspicious": 30, "phishing": 70}, {"clean": 0, "suspicious": 70, "phishing": 30},
              {"clean": 0, "suspicious": 30, "phishing": 101}],
)
def test_bad_bands_are_refused(bands):
    with pytest.raises(ValidationError):
        Bands.model_validate(bands)


@pytest.mark.parametrize(
    "value, expected",
    [("https://a.example.test/x.php", "hxxps[://]a[.]example[.]test/x[.]php"),
     ("ceo@example.com", "ceo[@]example[.]com"),
     ("a。example。test", "a[.]example[.]test"),
     ("HTTPS://A.EXAMPLE.TEST", "HxxPS[://]A[.]EXAMPLE[.]TEST"),
     ("https:[2001:db8::1]/a", "hxxps[:][2001:db8::1]/a"),
     ("HTTPS:[2001:db8::1]", "HxxPS[:][2001:db8::1]"),
     ("ht\ttps:[2001:db8::1]", "hxxps[:][2001:db8::1]"),
     ("javascript:alert(1)", "javascript[:]alert(1)"),
     ("mailto:a@example.test", "mailto[:]a[@]example[.]test"),
     ("hxxps[://]a[.]example[.]test", "hxxps[://]a[.]example[.]test"),
     ("a[.b@]c.example.test", "a[[.]b[@]]c[.]example[.]test"),  # half brackets are not defanged
     ("a[://b.example.test", "a[[://]b[.]example[.]test"),
     ("a[。]example[．]test[｡]x", "a[.]example[.]test[.]x"),
     ("hxxps[://]a[.]test/?u=hxxp[://]b", "hxxps[://]a[.]test/?u=hxxp[://]b")],
)
def test_defang_output_passes_the_verdict_check(value, expected):
    assert defang(value) == expected
    Ioc(kind="url", value=defang(value), source_field="test")


def test_a_failed_all_names_no_evidence():
    when = {"any": [
        {"all": [{"field": "sender.from_domain", "op": "starts_with", "value": "a"},
                 {"field": "sender.from_domain", "op": "ends_with", "value": ".nope"}]},
        {"field": "sender.from_domain", "op": "ends_with", "value": ".test"},
    ]}
    rule = Rule.model_validate(rule_with(when=when))
    (hit,) = evaluate((rule,), {"sender.from_domain": "a.test"})
    assert hit.reason.count("is a[.]test") == 1  # only the leaf that made the rule fire


def test_ideographic_dots_separate_labels():
    raw = "From: a@exámple。test\r\n".encode() + HEAD + b"\r\nhi\r\n"
    assert extract(parse(raw))["sender.from_domain"] == "xn--exmple-qta.test"


def test_deeply_nested_comments_in_from_do_not_crash():
    raw = b"From: " + b"(" * 5000 + b"x" + b")" * 5000 + b" <a@example.com>\r\n" + HEAD + b"\r\nhi\r\n"
    assert extract(parse(raw))["sender.from_domain"] is None


def test_a_huge_unicode_label_is_not_sent_to_idna():
    import time
    for size in (1_000, 20_000, 200_000):
        label = "".join(chr(0x4E00 + i % 20_000) for i in range(size))
        raw = f"From: a@{label}.test\r\n".encode() + HEAD + b"\r\nhi\r\n"
        start = time.monotonic()
        extract(parse(raw))
        assert time.monotonic() - start < 2, size


def test_yaml_merge_keys_still_load():
    loaded = yaml.load(
        "base: &b {weight: 10, name: x}\nrule:\n  <<: *b\n  name: y\n",
        Loader=_SafeUniqueLoader,
    )
    assert loaded["rule"] == {"weight": 10, "name": "y"}  # an own key overrides a merged one


@pytest.mark.parametrize(
    "text",
    [
        "rule:\n  <<: {weight: 10, weight: 90}\n  name: y\n",  # inside an inline operand
        "rule:\n  <<: [{name: x}, {weight: 10, weight: 90}]\n",  # inside one of a list of operands
        "rule:\n  <<: {<<: {weight: 10, weight: 90}}\n",  # inside a nested merge
    ],
)
def test_a_key_repeated_inside_a_merged_mapping_is_refused(text):
    with pytest.raises(yaml.constructor.ConstructorError, match="duplicate key 'weight'"):
        yaml.load(text, Loader=_SafeUniqueLoader)


def test_a_list_of_merges_still_loads():
    loaded = yaml.load("rule:\n  <<: [{name: x}, {weight: 10}]\n  name: y\n", Loader=_SafeUniqueLoader)
    assert loaded["rule"] == {"weight": 10, "name": "y"}


@pytest.mark.parametrize(
    "domain, expected",
    [
        ("faß.test", "xn--fa-hia.test"),  # IDNA2008 keeps ß; IDNA2003 would give "fass.test"
        ("ｅｘａｍｐｌｅ.test", "example.test"),  # UTS #46 maps full-width letters
        ("☃.test", "xn--n3h.test"),  # refused by IDNA2008, still converted by IDNA2003
    ],
)
def test_domains_convert_as_idna2008_first(domain, expected):
    from litir.domains import normalise_domain

    assert normalise_domain(domain) == expected


def test_a_second_merge_key_is_refused():
    with pytest.raises(yaml.constructor.ConstructorError, match="duplicate key '<<'"):
        yaml.load("rule:\n  <<: {name: x}\n  <<: {weight: 10}\n", Loader=_SafeUniqueLoader)


def test_an_override_inside_a_merged_mapping_is_not_a_repeat():
    text = "a: &a {x: 1}\nb: &b {<<: *a, x: 2}\nrule: {<<: *b, y: 3}\n"
    assert yaml.load(text, Loader=_SafeUniqueLoader) == yaml.safe_load(text)  # loads, as PyYAML does
