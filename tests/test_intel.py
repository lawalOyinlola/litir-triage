"""Threat intel tests. No test reaches URLhaus or VirusTotal: a fake fetcher answers instead, and
records every request so the tests can count them. Every name is reserved (D-135)."""

import hashlib
import json
import os
import sqlite3
import threading
import time
import urllib.parse
from datetime import UTC, datetime, timedelta
from email import policy
from email.message import EmailMessage
from pathlib import Path

import pytest

from litir import intel as intel_module
from litir.attachments import attachment_findings
from litir.intel import (
    URLHAUS,
    VIRUSTOTAL,
    VT_PER_DAY,
    FixedIntel,
    IntelCache,
    LiveIntel,
    check,
    from_env,
    virustotal_url_id,
)
from litir.net import Response
from litir.parse import parse
from litir.signals import extract
from litir.urls import url_findings
from litir.verdict import IntelResult

ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC = ROOT / "corpus" / "synthetic"
NOW = datetime(2026, 12, 10, 9, 30, tzinfo=UTC)
SHA = "a" * 64
LINK = "https://files.example.org/invoice/download"


def urlhaus_says(status: str) -> Response:
    return Response(200, json.dumps({"query_status": status}).encode())


def virustotal_says(malicious: object) -> Response:
    stats = {"malicious": malicious, "suspicious": 0, "harmless": 60, "undetected": 10}
    return Response(200, json.dumps({"data": {"attributes": {"last_analysis_stats": stats}}}).encode())


class FakeFetcher:
    """Answers by service; records each request."""

    def __init__(self, urlhaus=..., virustotal=...):  # None stands for no answer in time
        self.urlhaus = urlhaus_says("no_results") if urlhaus is ... else urlhaus
        self.virustotal = Response(404, b"{}") if virustotal is ... else virustotal
        self.requests = []

    def fetch(self, request):
        self.requests.append(request)
        url = request.full_url
        assert url.startswith((URLHAUS, VIRUSTOTAL)), "a request left the two fixed hosts"
        return self.urlhaus if url.startswith(URLHAUS) else self.virustotal


class Clock:
    """UTC time that moves only when the client sleeps, or when a test moves it."""

    def __init__(self, at=NOW):
        self.at, self.slept = at, []

    def __call__(self):
        return self.at

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.at += timedelta(seconds=seconds)


def live(cache, fetcher, now=NOW, clock=None, keys=("vt-key", "abusech-key")):
    clock = clock or Clock(now)
    return LiveIntel(cache, keys[0], keys[1], fetcher=fetcher, now=clock, sleep=clock.sleep)


def used(cache, times):
    """Record VirusTotal requests already made at these times, as another run would have."""
    cache._db.executemany("INSERT INTO virustotal_requests VALUES (?)", [(t.timestamp(),) for t in times])


# --- The task 10 check -----------------------------------------------------------------------


def run(email_paths, client):
    out = []
    for path in email_paths:
        email = parse(path.read_bytes())
        out.append((
            [f.intel for f in url_findings(email, client)],
            [f.intel for f in attachment_findings(email, intel=client)],
            check(email, client),
        ))
    return out


def test_a_second_run_makes_no_network_calls(tmp_path):
    paths = sorted(SYNTHETIC.glob("*.eml"))
    first = FakeFetcher(urlhaus=urlhaus_says("ok"), virustotal=virustotal_says(3))
    clock = Clock()
    cache = IntelCache(tmp_path / "intel.sqlite")
    before = run(paths, live(cache, first, clock=clock))
    cache.close()
    assert first.requests  # the first run asked

    second = FakeFetcher()
    cache = IntelCache(tmp_path / "intel.sqlite")
    after = run(paths, live(cache, second))
    assert second.requests == []
    assert after == before


def test_one_run_asks_once_per_indicator(tmp_path):
    fetcher = FakeFetcher()
    client = live(IntelCache(":memory:"), fetcher)
    email = parse((SYNTHETIC / "intel_listed_link.eml").read_bytes())
    url_findings(email, client)
    extract(email, intel=client)  # the signals ask about the same link again
    assert len(fetcher.requests) == 2  # one per source


def test_one_run_does_not_retry_a_failed_lookup():
    fetcher = FakeFetcher(urlhaus=Response(500, b""))
    client = live(IntelCache(":memory:"), fetcher, keys=(None, "abusech-key"))
    client.lookup("url", LINK)
    client.lookup("url", LINK)
    assert len(fetcher.requests) == 1


def test_errors_and_skipped_lookups_are_asked_again_next_run():
    cache = IntelCache(":memory:")
    assert live(cache, FakeFetcher(urlhaus=Response(500, b""))).lookup("url", LINK)[0].result == "error"
    again = FakeFetcher()
    assert live(cache, again).lookup("url", LINK)[0].result == "not listed"
    assert again.requests


def test_an_answer_older_than_a_day_is_asked_again():
    cache = IntelCache(":memory:")
    live(cache, FakeFetcher()).lookup("url", LINK)
    fresh = FakeFetcher()
    live(cache, fresh, now=NOW + timedelta(hours=23)).lookup("url", LINK)
    assert fresh.requests == []
    live(cache, fresh, now=NOW + timedelta(hours=25)).lookup("url", LINK)
    assert len(fresh.requests) == 2


def test_the_cache_file_holds_no_link_and_only_its_owner_can_read_it(tmp_path):
    path = tmp_path / "litir" / "intel.sqlite"
    cache = IntelCache(path)
    live(cache, FakeFetcher()).lookup("url", LINK)
    cache.close()
    assert LINK.encode() not in path.read_bytes()
    assert b"files.example.org" not in path.read_bytes()
    assert path.stat().st_mode & 0o777 == 0o600


# --- URLhaus ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "response, result",
    [
        (urlhaus_says("ok"), "listed"),
        (urlhaus_says("no_results"), "not listed"),
        (urlhaus_says("invalid_url"), "not listed"),
        (urlhaus_says("http_post_expected"), "error"),
        (Response(200, b"not json"), "error"),
        (Response(200, b"[1, 2]"), "error"),
        (Response(401, b'{"query_status": "ok"}'), "error"),  # a rejected key is not a listing
        (Response(429, b""), "not checked"),
        (None, "error"),
    ],
)
def test_urlhaus_answers(response, result):
    fetcher = FakeFetcher(urlhaus=response)
    [answer] = live(IntelCache(":memory:"), fetcher, keys=(None, "abusech-key")).lookup("url", LINK)
    assert (answer.source, answer.result, answer.detections) == ("urlhaus", result, None)


def test_urlhaus_requests_are_posts_with_the_key_in_a_header():
    fetcher = FakeFetcher()
    client = live(IntelCache(":memory:"), fetcher, keys=(None, "abusech-key"))
    client.lookup("url", LINK)
    client.lookup("file", SHA)
    url_request, file_request = fetcher.requests
    assert (url_request.full_url, url_request.method) == (URLHAUS + "url/", "POST")
    assert urllib.parse.parse_qs(url_request.data.decode()) == {"url": [LINK]}
    assert url_request.get_header("Auth-key") == "abusech-key"
    assert file_request.full_url == URLHAUS + "payload/"
    assert urllib.parse.parse_qs(file_request.data.decode()) == {"sha256_hash": [SHA]}


# --- VirusTotal ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "response, result, detections",
    [
        (virustotal_says(7), "detected", 7),
        (virustotal_says(0), "no detections", 0),
        (Response(404, b"{}"), "not listed", None),
        (virustotal_says(True), "error", None),
        (virustotal_says(-1), "error", None),
        (virustotal_says("7"), "error", None),
        (Response(200, b'{"data": {}}'), "error", None),
        (Response(200, b"not json"), "error", None),
        (Response(401, b"{}"), "error", None),
        (None, "error", None),
    ],
)
def test_virustotal_answers(response, result, detections):
    fetcher = FakeFetcher(virustotal=response)
    [answer] = live(IntelCache(":memory:"), fetcher, keys=("vt-key", None)).lookup("file", SHA)
    assert (answer.source, answer.result, answer.detections) == ("virustotal", result, detections)


def test_virustotal_requests_are_gets_by_hash_or_url_identifier():
    fetcher = FakeFetcher()
    client = live(IntelCache(":memory:"), fetcher, keys=("vt-key", None))
    client.lookup("file", SHA)
    client.lookup("url", LINK)
    file_request, url_request = fetcher.requests
    assert (file_request.full_url, file_request.get_method()) == (VIRUSTOTAL + "files/" + SHA, "GET")
    assert url_request.full_url == VIRUSTOTAL + "urls/" + virustotal_url_id(LINK)
    assert file_request.get_header("X-apikey") == "vt-key"


def test_the_virustotal_url_identifier_is_unpadded_base64url():
    assert virustotal_url_id("http://example.com/") == "aHR0cDovL2V4YW1wbGUuY29tLw"
    assert "=" not in virustotal_url_id("https://example.com/?a=b") and "/" not in virustotal_url_id(
        "https://example.com/??>>"
    )


def test_a_file_lookup_needs_a_real_sha256():
    fetcher = FakeFetcher()
    client = live(IntelCache(":memory:"), fetcher)
    assert client.lookup("file", "../users/me") == ()
    assert client.lookup("file", SHA.upper()) == ()
    assert fetcher.requests == []


def test_virustotal_waits_for_the_minute_window():
    fetcher, clock = FakeFetcher(), Clock()
    client = live(IntelCache(":memory:"), fetcher, clock=clock, keys=("vt-key", None))
    for n in range(4):
        client.lookup("file", f"{n:064x}")
        clock.at += timedelta(seconds=1)
    assert clock.slept == []
    client.lookup("file", f"{4:064x}")
    assert clock.slept == [56.0]  # the first of the four was 4 s ago
    assert len(fetcher.requests) == 5


def test_virustotal_is_not_asked_again_in_a_run_after_a_refusal():
    fetcher = FakeFetcher(virustotal=Response(429, b""))
    client = live(IntelCache(":memory:"), fetcher, keys=("vt-key", None))
    assert client.lookup("file", f"{1:064x}")[0].result == "not checked"
    assert client.lookup("file", f"{2:064x}")[0].result == "not checked"
    assert len(fetcher.requests) == 1


def test_virustotal_stops_at_the_daily_cap_and_after_a_refusal():
    cache = IntelCache(":memory:")
    used(cache, [NOW - timedelta(hours=1, seconds=n) for n in range(VT_PER_DAY - 1)])
    fetcher = FakeFetcher(virustotal=Response(429, b""))
    client = live(cache, fetcher, keys=("vt-key", None))
    assert client.lookup("file", f"{1:064x}")[0].result == "not checked"  # refused by VirusTotal
    assert client.lookup("file", f"{2:064x}")[0].result == "not checked"  # not asked
    assert len(fetcher.requests) == 1
    fresh = FakeFetcher()
    assert live(cache, fresh, keys=("vt-key", None)).lookup("file", f"{3:064x}")[0].result == (
        "not checked"
    )  # the day's 500 are used
    assert fresh.requests == []


def test_clients_that_share_a_cache_share_the_minute_window(tmp_path):
    path = tmp_path / "intel.sqlite"
    first = live(IntelCache(path), FakeFetcher(), keys=("vt-key", None))
    for n in range(4):
        first.lookup("file", f"{n:064x}")
    clock = Clock(NOW + timedelta(seconds=10))
    second = live(IntelCache(path), FakeFetcher(), clock=clock, keys=("vt-key", None))
    second.lookup("file", f"{4:064x}")
    assert clock.slept == [50.0]  # the next run waits for the first run's minute


def test_a_wait_into_the_next_utc_day_counts_against_that_day():
    cache = IntelCache(":memory:")
    late = datetime(2026, 12, 10, 23, 59, 50, tzinfo=UTC)
    earlier = [late - timedelta(hours=2, seconds=n) for n in range(VT_PER_DAY - 5)]
    used(cache, [*earlier, *(late - timedelta(seconds=n) for n in range(1, 5))])  # 499 that day
    clock = Clock(late)
    fetcher = FakeFetcher()
    assert live(cache, fetcher, clock=clock, keys=("vt-key", None)).lookup("file", SHA)[0].result == (
        "not listed"
    )
    assert clock.slept == [56.0] and len(fetcher.requests) == 1
    next_day = datetime(2026, 12, 11, tzinfo=UTC).timestamp()
    assert cache._db.execute(
        "SELECT COUNT(*) FROM virustotal_requests WHERE at >= ?", (next_day,)
    ).fetchone() == (1,)


def test_two_processes_cannot_both_take_the_last_request(tmp_path):
    path = tmp_path / "intel.sqlite"
    used(IntelCache(path), [NOW - timedelta(hours=1, seconds=n) for n in range(VT_PER_DAY - 1)])
    start, results = threading.Barrier(2), []

    def reserve():  # each with its own connection, as a second process would have
        cache = IntelCache(path)
        start.wait()
        results.append(cache.reserve_virustotal(lambda: NOW))

    threads = [threading.Thread(target=reserve) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results, key=lambda r: r is None) == [0.0, None]


def test_a_reservation_waits_for_another_writer_and_then_sees_its_request(tmp_path):
    path = tmp_path / "intel.sqlite"
    used(IntelCache(path), [NOW - timedelta(hours=1, seconds=n) for n in range(VT_PER_DAY - 1)])
    other = sqlite3.connect(path, isolation_level=None)
    other.execute("BEGIN IMMEDIATE")  # another process is taking the last request
    other.execute("INSERT INTO virustotal_requests VALUES (?)", (NOW.timestamp() - 30,))
    results = []
    thread = threading.Thread(target=lambda: results.append(IntelCache(path).reserve_virustotal(lambda: NOW)))
    thread.start()
    time.sleep(0.3)  # the reservation is now waiting for the lock, not reading old counts
    other.execute("COMMIT")
    thread.join()
    assert results == [None]


def test_the_clock_is_read_after_the_lock_is_held(tmp_path):
    path = tmp_path / "intel.sqlite"
    IntelCache(path)
    other = sqlite3.connect(path, isolation_level=None)
    other.execute("BEGIN IMMEDIATE")  # another process holds the write lock
    events = []

    def clock():
        events.append("clock read")
        return NOW

    thread = threading.Thread(target=lambda: IntelCache(path).reserve_virustotal(clock))
    thread.start()
    time.sleep(0.3)
    events.append("lock released")
    other.execute("COMMIT")
    thread.join()
    assert events == ["lock released", "clock read"]


def test_more_than_four_in_the_window_waits_for_the_right_one():
    cache = IntelCache(":memory:")
    used(cache, [NOW - timedelta(seconds=n) for n in range(1, 6)])  # five, from an older run
    clock = Clock()
    live(cache, FakeFetcher(), clock=clock, keys=("vt-key", None)).lookup("file", SHA)
    assert clock.slept == [56.0]  # until only three are left in the minute


def test_requests_from_before_yesterday_are_forgotten():
    cache = IntelCache(":memory:")
    used(cache, [NOW - timedelta(days=3)])
    cache.reserve_virustotal(lambda: NOW)
    assert cache._db.execute("SELECT COUNT(*) FROM virustotal_requests").fetchone() == (1,)


def test_an_older_cache_file_is_made_private(tmp_path):
    path = tmp_path / "intel.sqlite"
    path.touch(mode=0o644)
    path.chmod(0o644)
    IntelCache(path)
    assert path.stat().st_mode & 0o777 == 0o600


# --- Keys, sources and signals ---------------------------------------------------------------


def test_only_sources_with_a_key_are_asked():
    fetcher = FakeFetcher()
    answers = live(IntelCache(":memory:"), fetcher, keys=(None, "abusech-key")).lookup("url", LINK)
    assert [a.source for a in answers] == ["urlhaus"]
    assert all(r.full_url.startswith(URLHAUS) for r in fetcher.requests)


def test_no_key_means_no_client(monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "  ")
    assert from_env(":memory:") is None
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-key")
    assert isinstance(from_env(":memory:"), LiveIntel)


def test_the_default_cache_is_in_the_user_cache_folder(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert intel_module.default_cache_path() == tmp_path / "litir" / "intel.sqlite"


def says(source, result, detections=None):
    return IntelResult(source=source, checked_at=NOW, result=result, detections=detections)


def test_signals_take_the_strongest_answer_over_every_link_and_attachment():
    email = parse((SYNTHETIC / "attachment_double_extension.eml").read_bytes())
    [finding] = attachment_findings(email)
    raw = (SYNTHETIC / "intel_listed_link.eml").read_bytes()
    assert check(parse(raw), None) == {"urlhaus_listed": None, "virustotal_detections": None}
    client = FixedIntel({
        ("file", finding.sha256): (says("urlhaus", "listed"), says("virustotal", "detected", 9)),
    })
    assert check(email, client) == {"urlhaus_listed": True, "virustotal_detections": 9}
    quiet = FixedIntel({("url", LINK): (says("urlhaus", "not listed"), says("virustotal", "not listed"))})
    assert check(parse(raw), quiet) == {"urlhaus_listed": False, "virustotal_detections": None}
    skipped = FixedIntel({("url", LINK): (says("urlhaus", "error"), says("virustotal", "not checked"))})
    assert check(parse(raw), skipped) == {"urlhaus_listed": None, "virustotal_detections": None}


def test_the_highest_virustotal_count_wins():
    message = EmailMessage(policy=policy.SMTP)
    message["From"] = "<billing@example.com>"
    message["Subject"] = "t"
    message.set_content(f"Open {LINK}\n")
    message.add_attachment(b"invoice", maintype="application", subtype="pdf", filename="a.pdf")
    email = parse(message.as_bytes())
    sha = hashlib.sha256(b"invoice").hexdigest()
    for link_count, file_count in ((2, 6), (6, 2)):
        client = FixedIntel({
            ("url", LINK): (says("virustotal", "detected", link_count),),
            ("file", sha): (says("virustotal", "detected", file_count),),
        })
        assert check(email, client)["virustotal_detections"] == 6


def test_a_url_finding_carries_its_intel():
    email = parse((SYNTHETIC / "intel_listed_link.eml").read_bytes())
    client = FixedIntel({("url", LINK): (says("urlhaus", "listed"),)})
    [finding] = url_findings(email, client)
    assert finding.intel == (says("urlhaus", "listed"),)


def test_an_attachment_finding_carries_its_intel():
    email = parse((SYNTHETIC / "attachment_double_extension.eml").read_bytes())
    sha = attachment_findings(email)[0].sha256
    client = FixedIntel({("file", sha): (says("virustotal", "detected", 30),)})
    [finding] = attachment_findings(email, intel=client)
    assert finding.intel == (says("virustotal", "detected", 30),)


def test_the_cache_survives_two_clients_at_once(tmp_path):
    path = tmp_path / "intel.sqlite"
    one, two = IntelCache(path), IntelCache(path)
    live(one, FakeFetcher(urlhaus=urlhaus_says("ok"))).lookup("url", LINK)
    assert live(two, FakeFetcher()).lookup("url", LINK)[0].result == "listed"
    assert sqlite3.connect(path).execute("SELECT COUNT(*) FROM answers").fetchone()[0] == 2
    assert os.access(path, os.R_OK)
