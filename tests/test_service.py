"""The assistant service keeps its floor: local host, own origin, JSON, small bodies, strict CSP."""

import http.client
import json
import threading
from collections.abc import Iterator

import pytest

from litir.assistant import service


@pytest.fixture
def panel() -> Iterator[int]:
    server = service.serve(0, service.fake_task)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield port
    server.shutdown()
    server.server_close()


def request(port: int, method: str, path: str, body: bytes | None = None, **headers: str):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    base = {"Host": f"127.0.0.1:{port}"}
    base.update({k.replace("_", "-"): v for k, v in headers.items()})
    connection.request(method, path, body=body, headers=base)
    response = connection.getresponse()
    return response.status, dict(response.getheaders()), response.read()


def ask(port: int, body: bytes = b'{"question": "hi"}', **headers: str):
    defaults = {"Origin": f"http://127.0.0.1:{port}", "Content_Type": "application/json"}
    defaults.update(headers)
    return request(port, "POST", "/ask", body, **defaults)


def test_the_panel_has_the_strict_csp(panel: int) -> None:
    status, headers, body = request(panel, "GET", "/")
    assert status == 200 and b"Litir assistant" in body
    csp = headers["Content-Security-Policy"]
    assert "script-src 'self';" in csp and "img-src 'self' http://127.0.0.1:8787;" in csp
    assert "unsafe-inline" not in csp and headers["X-Frame-Options"] == "DENY"
    assert "Access-Control-Allow-Origin" not in headers


def test_a_question_from_the_panel_is_answered(panel: int) -> None:
    status, headers, body = ask(panel)
    assert status == 200 and "Access-Control-Allow-Origin" not in headers
    assert 'onerror="' in json.loads(body)["html"]  # rendered naively; the CSP stops it in the page


@pytest.mark.parametrize(
    ("headers", "body", "status"),
    [
        ({"Origin": "http://evil.test"}, b'{"question": "hi"}', 403),
        ({"Origin": ""}, b'{"question": "hi"}', 403),
        ({"Content_Type": "text/plain"}, b'{"question": "hi"}', 415),
        ({}, b"x" * (service.MAX_BODY + 1), 413),
        ({}, b'{"question": 7}', 400),
        ({}, b"not json", 400),
        ({}, b'{"question": "  "}', 400),
    ],
)
def test_other_requests_are_refused(panel: int, headers: dict, body: bytes, status: int) -> None:
    assert ask(panel, body, **headers)[0] == status


def test_another_host_name_is_refused(panel: int) -> None:
    assert request(panel, "GET", "/", Host="attacker.test")[0] == 421  # DNS rebinding
    assert ask(panel, Host=f"localhost:{panel}")[0] == 421


def test_only_the_panel_files_are_served(panel: int) -> None:
    for path in ["/../service.py", "/index.html", "/panel/../service.py", "/tools.py"]:
        assert request(panel, "GET", path)[0] == 404


def test_the_service_listens_on_localhost_only() -> None:
    assert service.HOST == "127.0.0.1"
