"""The one path for outbound HTTP: RDAP (task 7, D-141) and threat intel (task 10, D-145).

Every request is narrow (security-protocols, control 32):
- Callers build the URL from a fixed base and a checked value; nothing from an email names a host.
- Redirects are refused and the body is capped at MAX_RESPONSE bytes.
- The whole exchange (name lookup, connection, headers and body) runs in a worker thread that the
  caller waits for only until the deadline, and an answer that arrives after it is not used. A
  late worker is left to stop on its own: every socket call in it has a timeout, and the body
  loop checks the deadline. At most MAX_WORKERS run at once, late ones included.
- Any failure gives None. No error text is returned or logged, because it can hold the request
  and its key.
"""

import http.client
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

MAX_RESPONSE = 1_000_000  # bytes; an RDAP record or an intel report is a few kilobytes
MAX_WORKERS = 4  # requests in flight at once, late ones included
# A worker that missed its deadline keeps running until its socket times out. Over a folder of
# emails those could pile up, so a request that finds every slot taken gives None at once.
_SLOTS = threading.BoundedSemaphore(MAX_WORKERS)


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # urllib then raises HTTPError for the 3xx, which is returned as its status


class Fetcher:
    def __init__(self, timeout: float) -> None:
        self._timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect)

    def fetch(self, request: urllib.request.Request) -> Response | None:
        """The status and body, or None when there is no complete answer before the deadline."""
        if not _SLOTS.acquire(blocking=False):  # never wait: the caller's deadline still holds
            return None
        deadline = time.monotonic() + self._timeout
        result: list[Response] = []
        worker = threading.Thread(target=self._run, args=(request, deadline, result), daemon=True)
        try:
            worker.start()
        except RuntimeError:  # no thread could be started
            _SLOTS.release()
            return None
        worker.join(max(0.0, deadline - time.monotonic()))
        if worker.is_alive() or not result or time.monotonic() > deadline:
            return None
        return result[0]

    def _run(self, request: urllib.request.Request, deadline: float, result: list[Response]) -> None:
        try:
            self._fetch(request, deadline, result)
        finally:
            _SLOTS.release()  # when the worker ends, on time or late

    def _fetch(
        self, request: urllib.request.Request, deadline: float, result: list[Response]
    ) -> None:
        """Put the response in `result` if the whole exchange finishes in time; else leave it empty."""
        try:
            try:
                response = self._opener.open(request, timeout=self._timeout)
            except urllib.error.HTTPError as error:  # a 4xx or 5xx, or a refused redirect
                response = error
            with response:
                status, body = response.status, b""
                if status == 429:  # the answer is the status; a body of any size is not read
                    result.append(Response(status, b""))
                    return
                while len(body) <= MAX_RESPONSE:
                    if time.monotonic() > deadline:
                        return
                    chunk = response.read1(65_536)  # what has arrived, not a full 64 KB
                    if not chunk:
                        break
                    body += chunk
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError, AttributeError):
            return
        if len(body) <= MAX_RESPONSE and time.monotonic() <= deadline:
            result.append(Response(status, body))
