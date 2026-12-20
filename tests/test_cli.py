"""CLI tests (task 11). No test makes a network call: without --live none is made, and the --live
tests swap every live client for a fixed one. Every invented name is reserved (D-135)."""

import base64
import hashlib
import os
import shutil
import socket
from datetime import UTC, datetime
from pathlib import Path

import pytest

from litir import analyze as analyze_module
from litir import attachments as attachments_module
from litir import cli
from litir.analyze import Engine, Receiver, analyze, load_receiver
from litir.auth import FixedResolver
from litir.cli import main
from litir.intel import FixedIntel
from litir.rdap import FixedRdap
from litir.verdict import IntelResult, Verdict

NOW = datetime(2026, 12, 11, tzinfo=UTC)

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
SUBLIME = ROOT / "corpus" / "public" / "sublime"
SYNTHETIC = ROOT / "corpus" / "synthetic"


@pytest.fixture
def no_network(monkeypatch):
    """Any connection or name lookup fails the test."""

    def refuse(*args, **kwargs):
        raise AssertionError("a network call was made")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture
def in_repo(monkeypatch):
    monkeypatch.chdir(ROOT)  # the README runs the CLI from the repository folder


def test_a_file_gives_its_verdict_as_json(in_repo, no_network, capsys):
    assert main(["analyze", str(SUBLIME / "fedex_brand_impersonation.eml")]) == 0
    verdict = Verdict.model_validate_json(capsys.readouterr().out)
    # The watchlist reaches the sender checks: the lookalike rule needs it.
    assert "sender-lookalike-domain" in {hit.rule_id for hit in verdict.rules_fired}
    assert verdict.sender.lookalike_of is not None
    assert verdict.label == "phishing"


def test_without_live_nothing_is_asked_and_auth_says_why(in_repo, no_network, capsys):
    assert main(["analyze", str(SYNTHETIC)]) == 0
    capsys.readouterr()
    main(["analyze", str(SYNTHETIC / "intel_listed_link.eml")])
    verdict = Verdict.model_validate_json(capsys.readouterr().out)
    assert verdict.auth.spf.result == "none" and "--live" in verdict.auth.spf.detail
    assert all(finding.intel == () for finding in verdict.urls)


def test_live_passes_the_receiver_to_the_auth_checks(in_repo, no_network, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "LiveResolver", FixedResolver)
    monkeypatch.setattr(cli, "LiveRdap", FixedRdap)
    monkeypatch.setattr(cli, "from_env", lambda cache: None)
    seen = []
    real = analyze_module.check_auth

    def spy(email, raw, resolver, hosts, networks, body_complete):
        seen.append((hosts, networks))
        return real(email, raw, resolver, hosts, networks, body_complete)

    monkeypatch.setattr(analyze_module, "check_auth", spy)
    receiver = tmp_path / "receiver.yml"
    shutil.copy(ROOT / "receiver.example.yml", receiver)
    path = str(SUBLIME / "fedex_brand_impersonation.eml")
    assert main(["analyze", path, "--live", "--receiver", str(receiver)]) == 0
    assert seen == [(("mx.sigkollect.test",), ("192.0.2.0/24",))]
    verdict = Verdict.model_validate_json(capsys.readouterr().out)
    assert "--live" not in verdict.auth.spf.detail  # checked, with fixed DNS answers


def test_live_asks_intel_only_with_a_key(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)  # no .env here
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    for key in ("VIRUSTOTAL_API_KEY", "ABUSECH_AUTH_KEY"):
        monkeypatch.delenv(key, raising=False)
    assert cli.live_clients(False) == {}
    assert cli.live_clients(True)["intel"] is None
    assert not (tmp_path / "cache").exists()  # no key: no cache file either
    (tmp_path / ".env").write_text("ABUSECH_AUTH_KEY='abusech-key'\nOTHER=x\n")
    assert cli.live_clients(True)["intel"] is not None
    assert "OTHER" not in os.environ


def test_env_file_does_not_override_the_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "from-environment")
    (tmp_path / ".env").write_text("VIRUSTOTAL_API_KEY=from-file\n")
    cli.load_env_keys(tmp_path / ".env")
    assert os.environ["VIRUSTOTAL_API_KEY"] == "from-environment"


def corpus(tmp_path: Path) -> Path:
    (tmp_path / "phish").mkdir()
    (tmp_path / "benign").mkdir()
    (tmp_path / "loose").mkdir()
    shutil.copy(SUBLIME / "fedex_brand_impersonation.eml", tmp_path / "phish")
    shutil.copy(SYNTHETIC / "reply_to_same_org.eml", tmp_path / "phish")
    shutil.copy(SYNTHETIC / "attachment_html_login.eml", tmp_path / "phish")  # suspicious
    shutil.copy(SYNTHETIC / "link_text_matches.eml", tmp_path / "benign")
    shutil.copy(SYNTHETIC / "attachment_double_extension.eml", tmp_path / "loose")
    (tmp_path / "tiers.yml").write_text("phishing: [phish]\nclean: [benign]\n")
    return tmp_path


def test_a_folder_gives_the_detection_and_false_positive_rates(in_repo, no_network, tmp_path, capsys):
    assert main(["analyze", str(corpus(tmp_path))]) == 0
    out = capsys.readouterr().out
    assert "Phishing tier: 3 emails, 2 flagged (detection rate 66.7%): 1 phishing, 1 suspicious" in out
    assert "Clean tier: 1 emails, 0 flagged (false-positive rate 0.0%)" in out
    assert "Not in a tier: 1 emails, 1 flagged" in out
    assert "phish/fedex_brand_impersonation.eml" in out


def test_a_folder_without_tiers_counts_everything_together(in_repo, no_network, tmp_path, capsys):
    folder = corpus(tmp_path)
    (folder / "tiers.yml").unlink()
    main(["analyze", str(folder)])
    assert "All: 5 emails, 3 flagged" in capsys.readouterr().out


def test_json_lines_for_a_folder_with_the_summary_apart(in_repo, no_network, tmp_path, capsys):
    main(["analyze", str(corpus(tmp_path)), "--json"])
    captured = capsys.readouterr()
    verdicts = [Verdict.model_validate_json(line) for line in captured.out.splitlines()]
    assert len(verdicts) == 5
    assert "Phishing tier" in captured.err


def test_a_file_name_cannot_write_to_the_terminal(in_repo, no_network, tmp_path, capsys):
    shutil.copy(SYNTHETIC / "link_text_matches.eml", tmp_path / "a\x1b[2Jb.eml")
    main(["analyze", str(tmp_path)])
    out = capsys.readouterr().out
    assert "\x1b" not in out and "a<U+001B>[2Jb.eml" in out


def test_a_huge_file_is_not_kept_in_full_but_its_id_hashes_every_byte(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "MAX_BYTES", 10)
    big = tmp_path / "big.eml"
    big.write_bytes(b"x" * 3_000_000)  # past one 1 MiB block, so the loop runs
    kept, digest = cli.read_email(big)
    assert len(kept) == 11
    assert digest == hashlib.sha256(big.read_bytes()).hexdigest()


def test_two_huge_files_with_the_same_start_get_different_ids(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "MAX_BYTES", 10)
    for name, tail in (("a.eml", b"a"), ("b.eml", b"b")):
        (tmp_path / name).write_bytes(b"x" * 100 + tail)
    ids = []
    for name in ("a.eml", "b.eml"):
        main(["analyze", str(tmp_path / name)])
        ids.append(Verdict.model_validate_json(capsys.readouterr().out).message_id)
    assert ids == [hashlib.sha256(b"x" * 100 + t).hexdigest() for t in (b"a", b"b")]


def test_a_message_id_that_is_not_utf8_still_gives_json(in_repo, tmp_path, capsys):
    path = tmp_path / "m.eml"
    path.write_bytes(b"From: <a@example.com>\r\nMessage-ID: <\xff\xfe@example.com>\r\n\r\nhi\r\n")
    assert main(["analyze", str(path)]) == 0
    verdict = Verdict.model_validate_json(capsys.readouterr().out)
    assert verdict.header_message_id == "<\ufffd\ufffd[@]example[.]com>"


def verdict_for(tmp_path, capsys, headers: bytes) -> Verdict:
    path = tmp_path / "m.eml"
    path.write_bytes(b"From: <a@example.com>\r\n" + headers + b"\r\nhi\r\n")
    assert main(["analyze", str(path)]) == 0
    return Verdict.model_validate_json(capsys.readouterr().out)


# Task 15 (D-152): the triage list shows each email's subject and date.
def test_the_subject_is_decoded_on_one_line_with_controls_shown_and_defanged(
    in_repo, tmp_path, capsys
):
    # "Pay =?UTF-8?B?...?=" decodes to "Pay at example.com \u202efdp.exe", folded over two lines.
    encoded = "Pay at example.com \u202efdp.exe".encode()
    word = b"=?UTF-8?B?" + base64.b64encode(encoded) + b"?="
    verdict = verdict_for(tmp_path, capsys, b"Subject: Urgent:\r\n " + word + b"\r\n")
    assert verdict.subject == "Urgent: Pay at example[.]com <U+202E>fdp[.]exe"


def test_control_characters_in_the_subject_become_spaces(in_repo, tmp_path, capsys):
    verdict = verdict_for(tmp_path, capsys, b"Subject: a\x1b[2Jb\r\n")
    assert verdict.subject == "a [2Jb"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        # Unencoded UTF-8 next to an encoded word stays as it is.
        ("caf\u00e9 =?UTF-8?Q?test?=".encode(), "caf\u00e9 test"),
        ("\u4f60\u597d =?UTF-8?Q?test?=".encode(), "\u4f60\u597d test"),
        (b"=?x-unknown?Q?hi?=", "hi"),  # an unknown charset still gives its text
        (b"=?utf-8\x00?Q?hello?=", "=?utf-8 ?Q?hello?="),  # a broken charset: kept, no crash
    ],
)
def test_encoded_words_decode_and_a_broken_one_does_not_stop_the_analysis(
    in_repo, tmp_path, capsys, raw, expected
):
    verdict = verdict_for(tmp_path, capsys, b"Subject: " + raw + b"\r\n")
    assert verdict.subject == expected


def test_a_long_subject_is_cut(in_repo, tmp_path, capsys):
    verdict = verdict_for(tmp_path, capsys, b"Subject: " + b"a" * 5000 + b"\r\n")
    assert verdict.subject == "a" * analyze_module.MAX_SUBJECT


def test_no_subject_and_no_date_give_none(in_repo, tmp_path, capsys):
    verdict = verdict_for(tmp_path, capsys, b"Subject:   \r\n")
    assert verdict.subject is None and verdict.sent_at is None


@pytest.mark.parametrize(
    ("date", "expected"),
    [
        (b"Thu, 10 Dec 2026 10:30:00 +0100", datetime(2026, 12, 10, 9, 30, tzinfo=UTC)),
        (b"Thu, 10 Dec 2026 09:30:00 -0000", datetime(2026, 12, 10, 9, 30, tzinfo=UTC)),
        (b"Fri, 1 Jan 2100 00:00:00 +0000", datetime(2100, 1, 1, tzinfo=UTC)),  # kept: the UI flags it
        (b"yesterday", None),
        (b"Thu, 10 Dec 2026 25:99:00 +0000", None),
    ],
)
def test_the_date_header_is_read_in_utc_or_given_as_none(in_repo, tmp_path, capsys, date, expected):
    verdict = verdict_for(tmp_path, capsys, b"Date: " + date + b"\r\n")
    assert verdict.sent_at == expected


def test_a_yara_rule_that_does_not_compile_is_a_configuration_error(in_repo, tmp_path, capsys):
    rules = tmp_path / "rules"
    shutil.copytree(RULES, rules)
    (rules / "yara" / "broken.yar").write_text("rule broken { condition: nonsense }\n")
    assert main(["analyze", str(SYNTHETIC / "new_domain.eml"), "--rules", str(rules)]) == 2
    assert "cannot load the configuration" in capsys.readouterr().err


def test_bad_input_gives_a_message_not_a_traceback(in_repo, tmp_path, capsys):
    assert main(["analyze", str(tmp_path / "missing.eml")]) == 2
    assert "no such file or folder" in capsys.readouterr().err
    bad = tmp_path / "receiver.yml"
    bad.write_text("trusted_networks: [not-a-network]\n")
    assert main(["analyze", str(SYNTHETIC / "new_domain.eml"), "--receiver", str(bad)]) == 2
    assert "cannot load the configuration" in capsys.readouterr().err
    assert main(["analyze", str(tmp_path), "--rules", str(tmp_path / "none")]) == 2
    capsys.readouterr()
    named = tmp_path / "a\x1b[2Jb.yml"  # a YAML error quotes the file name
    named.write_text("trusted_hosts: [a\n")
    assert main(["analyze", str(SYNTHETIC / "new_domain.eml"), "--receiver", str(named)]) == 2
    err = capsys.readouterr().err
    assert "\x1b" not in err and "<U+001B>[2J" in err


@pytest.mark.parametrize(
    "text",
    [
        "trusted_hosts: [mx.example.com]\nextra: 1\n",  # an unknown key
        "trusted_networks: [300.1.2.0/24]\n",
        "trusted_hosts: mx.example.com\n",  # a string, not a list
        "trusted_networks: [192.0.2.1/24]\n",  # host bits set: a /24 or the one address?
    ],
)
def test_the_receiver_file_is_strict(tmp_path, text):
    path = tmp_path / "receiver.yml"
    path.write_text(text)
    with pytest.raises(ValueError):
        load_receiver(path)


def test_receiver_hosts_are_compared_in_lower_case():
    assert Receiver(trusted_hosts=["MX.Example.COM."]).trusted_hosts == ["mx.example.com"]


def test_offline_auth_never_reaches_the_rules(monkeypatch):
    seen = []
    real = analyze_module.extract

    def spy(email, **kwargs):
        seen.append(kwargs["auth"])
        return real(email, **kwargs)

    monkeypatch.setattr(analyze_module, "extract", spy)
    verdict = analyze((SYNTHETIC / "new_domain.eml").read_bytes(), Engine.from_folder(RULES))
    assert seen == [None]  # "not checked" is not a result a rule may read
    assert verdict.auth.dmarc.result == "none"


def test_each_attachment_is_scanned_once(monkeypatch):
    """The score and the findings come from one scan, so they cannot disagree on a timeout."""
    calls = []
    real = attachments_module._facts

    def spy(attachment, rules):
        calls.append(attachment.filename)
        return real(attachment, rules)

    monkeypatch.setattr(attachments_module, "_facts", spy)
    raw = (SYNTHETIC / "attachment_clean_pdf.eml").read_bytes()
    verdict = analyze(raw, Engine.from_folder(RULES))
    assert len(calls) == len(verdict.attachments) == 1


def test_an_email_past_the_parse_limits_is_not_scored_clean():
    raw = (SYNTHETIC / "parse_too_many_parts.eml").read_bytes()
    verdict = analyze(raw, Engine.from_folder(RULES))
    assert "email-parse-limit" in {hit.rule_id for hit in verdict.rules_fired}
    assert verdict.label == "suspicious"


def test_intel_answers_reach_the_rules_and_the_findings():
    link = "https://files.example.org/invoice/download"
    listed = IntelResult(source="urlhaus", checked_at=NOW, result="listed")
    engine = Engine.from_folder(RULES, intel=FixedIntel({("url", link): (listed,)}))
    verdict = analyze((SYNTHETIC / "intel_listed_link.eml").read_bytes(), engine)
    assert "intel-urlhaus-listed" in {hit.rule_id for hit in verdict.rules_fired}
    assert verdict.urls[0].intel == (listed,)


def test_iocs_name_each_link_its_host_each_hash_and_each_sender_once():
    engine = Engine.from_folder(RULES)
    raw = (
        b"From: <billing@example.com>\r\nReply-To: <billing@example.com>\r\nSubject: t\r\n"
        b"Content-Type: text/plain\r\n\r\n"
        b"See http://192.0.2.7/a and https://files.example.org/x and https://files.example.org/y\r\n"
    )
    iocs = [(i.kind, i.value, i.source_field) for i in analyze(raw, engine).iocs]
    assert iocs == [
        ("url", "hxxp[://]192[.]0[.]2[.]7/a", "urls[0]"),
        ("ip", "192[.]0[.]2[.]7", "urls[0]"),
        ("url", "hxxps[://]files[.]example[.]org/x", "urls[1]"),
        ("domain", "files[.]example[.]org", "urls[1]"),
        ("url", "hxxps[://]files[.]example[.]org/y", "urls[2]"),
        ("email", "billing[@]example[.]com", "sender.from_address"),
    ]


def test_the_readme_commands_work(in_repo, no_network, capsys):
    """Every offline `litir analyze` command in the README runs from the repository folder."""
    readme = (ROOT / "README.md").read_text()
    commands = [
        line.split("#")[0].split()[3:]
        for line in readme.splitlines()
        if line.startswith("uv run litir analyze") and "--live" not in line
    ]
    assert len(commands) >= 2, "the README names no offline analyze command"
    for args in commands:
        assert main([a for a in args if a not in (">", "verdicts.jsonl")]) == 0, args
