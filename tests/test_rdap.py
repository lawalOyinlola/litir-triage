"""RDAP tests. The live client is tested against a server on 127.0.0.1 only: no test reaches a
registry, and the real bootstrap is swapped for one that points at that server."""

import hashlib
import json
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from typing import ClassVar

import pytest

from litir import rdap
from litir.rdap import FixedRdap, LiveRdap, domain_age_days, registration_date

NOW = datetime(2026, 12, 10, tzinfo=UTC)
RECORD = json.dumps(
    {"events": [{"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"},
                {"eventAction": "registration", "eventDate": "2026-12-01T12:00:00Z"}]}
).encode()


def test_the_vendored_bootstrap_is_the_pinned_one():
    data = files("litir.data").joinpath("rdap-dns.json").read_bytes()
    assert hashlib.sha256(data).hexdigest() == (
        "18cbb40fc575062599a4be8e1fdecd84717cf512cab3b31dfdc785023020926c"
    )


def test_only_https_servers_are_used():
    assert rdap._servers() and all(u.startswith("https://") for u in rdap._servers().values())


@pytest.mark.parametrize(
    "domain",
    ["a/../b.com", "b.com/x", "b.com?x=1", "b.com#x", "-b.com", "b..com", "B.com", "b.com.", "",
     "b.notatld", "bа.com", "a" * 64 + ".com", ("a" * 63 + ".") * 4 + "com"],
)
def test_a_domain_that_could_change_the_url_is_never_asked_about(domain):
    assert LiveRdap().url(domain) is None


def test_the_url_names_only_the_domain():
    assert LiveRdap().url("xn--exmple-qta.com").endswith("/domain/xn--exmple-qta.com")


@pytest.mark.parametrize(
    "body, expected",
    [
        (RECORD, datetime(2026, 12, 1, 12, tzinfo=UTC)),
        (b'{"events": [{"eventAction": "registration", "eventDate": "2026-12-01T13:00:00+01:00"}]}',
         datetime(2026, 12, 1, 12, tzinfo=UTC)),
        (b'{"events": []}', None),
        (b'{"events": [{"eventAction": "registration", "eventDate": 5}]}', None),
        (b'{"events": [{"eventAction": "registration", "eventDate": "yesterday"}]}', None),
        (b"[]", None),
        (b"not json", None),
        (b"[" * 100_000 + b"]" * 100_000, None),  # nested too deep
    ],
)
def test_registration_date_reads_only_a_well_formed_record(body, expected):
    found = registration_date(body)
    assert found == expected
    assert found is None or found.tzinfo is UTC


def test_age_is_counted_from_the_organisational_domain():
    fixed = FixedRdap({"example.com": datetime(2026, 12, 1, tzinfo=UTC)})
    assert domain_age_days("mail.example.com", fixed, NOW) == 9
    assert domain_age_days("example.org", fixed, NOW) is None
    assert domain_age_days(None, fixed, NOW) is None
    future = FixedRdap({"example.com": datetime(2027, 1, 1, tzinfo=UTC)})
    assert domain_age_days("example.com", future, NOW) == 0


# --- The live client, against a local server ------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    mode = "ok"
    paths: ClassVar[list[str]] = []

    def do_GET(self):  # the name http.server calls
        Handler.paths.append(self.path)
        if Handler.mode == "redirect" and self.path != "/followed":
            self.send_response(302)
            self.send_header("Location", "/followed")  # back to this server, which would answer
            self.end_headers()
            return
        if Handler.mode == "error":
            self.send_response(404)
            self.end_headers()
            return
        body = RECORD if Handler.mode != "big" else b" " * (rdap.MAX_RESPONSE + 10) + RECORD
        self.send_response(200)
        self.send_header("Content-Type", "application/rdap+json")
        self.end_headers()
        if Handler.mode == "slow":
            for byte in body[:40]:
                self.wfile.write(bytes([byte]))
                self.wfile.flush()
                time.sleep(0.05)
            return
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def local(monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}/"
    monkeypatch.setattr(rdap, "_servers", lambda: {"test": base})
    Handler.paths = []
    yield Handler
    server.shutdown()
    server.server_close()


def test_a_live_answer_is_read(local):
    local.mode = "ok"
    assert LiveRdap().registered("new-domain.test") == datetime(2026, 12, 1, 12, tzinfo=UTC)
    assert local.paths == ["/domain/new-domain.test"]


@pytest.mark.parametrize("mode", ["redirect", "error", "big"])
def test_a_redirect_an_error_or_a_huge_body_gives_none(local, mode):
    local.mode = mode
    assert LiveRdap().registered("new-domain.test") is None
    assert len(local.paths) == 1  # the redirect was not followed


def test_a_server_that_drips_bytes_hits_the_deadline(local):
    local.mode = "slow"
    start = time.monotonic()
    assert LiveRdap(timeout=0.5).registered("new-domain.test") is None
    assert time.monotonic() - start < 1.5
