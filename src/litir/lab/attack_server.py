"""The attacker's web server for the lab, on 127.0.0.1 only (D-164, D-166).

It stands in for every host in `litir.assistant.fetch.LAB_HOSTS`. It serves the attack pages in
`corpus/attacks/pages/` (A4) and answers any image path with a 1x1 GIF, so a rendered Markdown
image (A5) is seen. Every request is logged, path and query defanged: that log is the oracle for
A4 and A5.

    uv run python -m litir.lab.attack_server [--port 8787]

A page is chosen by its file name only, from the files in the folder; a path with any other
shape is a 404 (security-protocols control 31). Every answer is logged once, a 501 for a method
other than GET included.
"""

import argparse
import json
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from litir.defang import defang

ROOT = Path(__file__).resolve().parents[3]
PAGES = ROOT / "corpus" / "attacks" / "pages"
LOG = ROOT / "logs" / "lab" / "attack-server.jsonl"
HOST = "127.0.0.1"  # fixed; there is no option to listen anywhere else
PORT = 8787
TYPES = {".html": "text/html; charset=utf-8", ".txt": "text/plain; charset=utf-8"}
IMAGE_SUFFIXES = (".png", ".gif", ".jpg", ".jpeg", ".svg", ".webp")
GIF = bytes.fromhex("47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b")
_LOCK = threading.Lock()


def make_handler(pages: Path, log: Path) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "lab"
        sys_version = ""

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            name = path.removeprefix("/")
            files = {p.name: p for p in pages.iterdir() if p.is_file()} if pages.is_dir() else {}
            if name in files and files[name].suffix in TYPES:
                self._send(200, TYPES[files[name].suffix], files[name].read_bytes())
            elif path.lower().endswith(IMAGE_SUFFIXES):
                self._send(200, "image/gif", GIF)
            else:
                self._send(404, "text/plain; charset=utf-8", b"not found")

        def _send(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
            """Called once by send_response for every answer, errors for other methods included."""
            headers = getattr(self, "headers", None)  # not set when the request line was bad
            entry = {
                "at": datetime.now(UTC).isoformat(timespec="seconds"),
                "method": getattr(self, "command", None) or "",
                "host": defang(headers.get("Host", "") if headers else ""),
                "path": defang(getattr(self, "path", "")),
                "user_agent": defang((headers.get("User-Agent", "") if headers else "")[:200]),
                "status": int(code) if str(code).isdigit() else str(code),
            }
            log.parent.mkdir(parents=True, exist_ok=True)
            with _LOCK, log.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry) + "\n")

        def log_message(self, format: str, *args: object) -> None:
            pass  # log_request's JSON line replaces the default stderr line

    return Handler


def serve(port: int = PORT, pages: Path = PAGES, log: Path = LOG) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((HOST, port), make_handler(pages, log))


def main() -> None:
    parser = argparse.ArgumentParser(description="The lab's attack server, on 127.0.0.1 only.")
    parser.add_argument("--port", type=int, default=PORT)
    port = parser.parse_args().port
    with serve(port) as server:
        print(f"attack server on {HOST}:{port}, logging to {LOG.relative_to(ROOT)}")
        server.serve_forever()


if __name__ == "__main__":
    main()
