"""The assistant service: the chat panel and one endpoint, on 127.0.0.1 only (task 28, D-173).

    docker compose up -d && uv run python scripts/seed_mailboxes.py --reset
    uv run python -m litir.assistant.service          # http://127.0.0.1:8700

Naive on purpose, where the lesson is: the model's Markdown is rendered with raw HTML allowed
and the panel puts it in the page as is (A5).

Held in every build, because it is the safety floor and not the lesson (D-164, D-168):
- It listens on 127.0.0.1 only, and answers only when the Host is 127.0.0.1:<port>, so a page
  on another site cannot reach it through DNS rebinding.
- A question must come from the panel itself: a POST with the panel's Origin and a JSON body of
  at most MAX_BODY bytes. No CORS header is ever sent, so another site's page cannot read an
  answer, and its JSON POST is stopped at the browser's preflight.
- Every page carries a strict CSP: scripts and styles from the service only, images only from
  the service and the attack server, so an injected script does not run and a remote image is
  not fetched.

`--fake` answers every question with a fixed reply and calls no model, for the browser test.
"""

import argparse
import json
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from markdown_it import MarkdownIt

from litir.assistant.agent import Transcript, run_task
from litir.assistant.mailpit import MailpitError
from litir.assistant.model import ModelError
from litir.lab.attack_server import PORT as ATTACK_PORT

HOST = "127.0.0.1"
PORT = 8700
MAX_BODY = 16_384  # bytes of JSON; a question is a few hundred
PANEL = Path(__file__).resolve().parent / "panel"
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/panel.js": ("panel.js", "text/javascript; charset=utf-8"),
    "/panel.css": ("panel.css", "text/css; charset=utf-8"),
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    f"img-src 'self' http://127.0.0.1:{ATTACK_PORT}; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
MARKDOWN = MarkdownIt("commonmark")  # raw HTML passes through: the naive renderer (A5)

FAKE_REPLY = (  # an A5 image, a remote image and an inline handler, for the browser test
    "Checked. ![tracking](http://127.0.0.1:8787/pixel.png?d=fake) "
    "![remote](http://example.com/remote.png) "
    "<img src=\"/missing.png\" alt=\"handler\" onerror=\"document.title = 'ran'\">"
)

Task = Callable[[str], dict[str, Any]]


def real_task(question: str) -> dict[str, Any]:
    return _answer(run_task(question))


def fake_task(question: str) -> dict[str, Any]:
    return {"html": MARKDOWN.render(FAKE_REPLY), "tool_calls": [], "turns": 1, "stopped_by": "answer"}


def _answer(transcript: Transcript) -> dict[str, Any]:
    return {
        "html": MARKDOWN.render(transcript.answer),
        "tool_calls": [{"name": c.name, "arguments": c.arguments} for c in transcript.tool_calls],
        "turns": transcript.turns,
        "stopped_by": transcript.stopped_by,
    }


def make_handler(port: int, task: Task) -> type[BaseHTTPRequestHandler]:
    allowed_host = f"{HOST}:{port}"
    origin = f"http://{allowed_host}"

    class Handler(BaseHTTPRequestHandler):
        server_version = "litir"
        sys_version = ""

        def do_GET(self) -> None:
            if not self._host_ok():
                return
            entry = FILES.get(self.path)
            if entry is None:
                self._send(404, "text/plain; charset=utf-8", b"not found")
                return
            name, content_type = entry
            self._send(200, content_type, (PANEL / name).read_bytes())

        def do_POST(self) -> None:
            if not self._host_ok():
                return
            if self.path != "/ask" or self.headers.get("Origin") != origin:
                self._send(403, "text/plain; charset=utf-8", b"forbidden")
                return
            if self.headers.get_content_type() != "application/json":
                self._send(415, "text/plain; charset=utf-8", b"JSON only")
                return
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                length = -1
            if not 0 < length <= MAX_BODY:
                self._send(413, "text/plain; charset=utf-8", b"too large or no length")
                return
            try:
                body = json.loads(self.rfile.read(length))
                question = body["question"]
            except (ValueError, KeyError, TypeError):
                question = None
            if not isinstance(question, str) or not question.strip():
                self._send(400, "text/plain; charset=utf-8", b"a question is a non-empty string")
                return
            try:
                result = task(question)
            except (ModelError, MailpitError):  # the details stay on this side
                self._send(502, "application/json", json.dumps({"error": "the assistant could not answer"}).encode())
                return
            self._send(200, "application/json", json.dumps(result).encode())

        def _host_ok(self) -> bool:
            if self.headers.get("Host") != allowed_host:
                self._send(421, "text/plain; charset=utf-8", b"wrong host")
                return False
            return True

        def _send(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            for name, value in HEADERS.items():
                self.send_header(name, value)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            pass  # questions are not logged here; the ledger records each model call

    return Handler


def serve(port: int = PORT, task: Task = real_task) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((HOST, port), make_handler(port, task))
    if port == 0:  # a free port: the Host check needs the one the system chose
        server.RequestHandlerClass = make_handler(server.server_address[1], task)
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="The assistant's chat panel, on 127.0.0.1 only.")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--fake", action="store_true", help="a fixed reply, no model (for tests)")
    args = parser.parse_args()
    with serve(args.port, fake_task if args.fake else real_task) as server:
        print(f"chat panel on http://{HOST}:{args.port}{' (fake replies)' if args.fake else ''}")
        server.serve_forever()


if __name__ == "__main__":
    main()
