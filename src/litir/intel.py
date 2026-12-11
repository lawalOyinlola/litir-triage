"""Threat intel: URLhaus and VirusTotal lookups for links and attachment hashes (task 10, D-145).

Lookups only. Nothing is uploaded or submitted: an uploaded file becomes visible to other
VirusTotal users, and a private attachment must never be. What is sent is each link as found and
each attachment's SHA-256. A link can hold the recipient's own tokens, so the lookups run only
when the analyst has set a key (`.env.example`), and the CLI (task 11) decides when to ask.

- URLhaus (abuse.ch): POST `v1/url/` and `v1/payload/` with the `Auth-Key` header. "listed"
  means the URL or file is in URLhaus, online or not.
- VirusTotal API v3: GET `files/<sha256>` and `urls/<id>` with the `x-apikey` header. The result
  is the number of engines that call it malicious (`last_analysis_stats.malicious`). The free
  API allows 4 requests a minute and 500 a day, so requests wait for the minute window and stop
  for the day at the cap. Each request is reserved in the cache first, in one locked transaction,
  so every client and process that shares the cache shares the limits. The free API is not for
  commercial products.
- Cache: one SQLite file (`default_cache_path`), keyed by source and the SHA-256 of the
  indicator, so the file holds no links. An answer is kept for CACHE_TTL; an error or a skipped
  lookup is not kept. A second run over the same emails makes no request.
- Requests go through `net.Fetcher` to two fixed hosts. A file hash must be 64 hex digits and a
  URL becomes VirusTotal's base64 identifier, so nothing from an email changes the host or path.
- `IntelResult.result` is one of a fixed set of words that Litir writes; no text from either
  service reaches the verdict.
"""

import base64
import hashlib
import json
import os
import re
import sqlite3
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal, Protocol

from litir import urls
from litir.net import Fetcher
from litir.parse import ParsedEmail
from litir.verdict import IntelResult

URLHAUS = "https://urlhaus-api.abuse.ch/v1/"
VIRUSTOTAL = "https://www.virustotal.com/api/v3/"
INTEL_TIMEOUT = 10.0  # seconds per request
CACHE_TTL = timedelta(hours=24)  # lists change, so an answer is asked again after a day
VT_PER_MINUTE = 4
VT_PER_DAY = 500
_SHA256 = re.compile(r"[0-9a-f]{64}")

Kind = Literal["url", "file"]


class Intel(Protocol):
    def lookup(self, kind: Kind, indicator: str) -> tuple[IntelResult, ...]:
        """What each configured source says about a URL or a file's SHA-256."""


@dataclass
class FixedIntel:
    """Fixed answers for tests: {(kind, indicator): results}. Anything else has no answer."""

    answers: dict[tuple[str, str], tuple[IntelResult, ...]] = field(default_factory=dict)

    def lookup(self, kind: Kind, indicator: str) -> tuple[IntelResult, ...]:
        return self.answers.get((kind, indicator), ())


# --- Cache -----------------------------------------------------------------------------------


def default_cache_path() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "litir" / "intel.sqlite"


class IntelCache:
    """Answers by source and indicator hash, and the time of each VirusTotal request."""

    def __init__(self, path: Path | str) -> None:
        if str(path) != ":memory:":
            path = Path(path)
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.touch(mode=0o600, exist_ok=True)
            os.chmod(path, 0o600)  # an older file too: only this user can read which links were seen
        # Autocommit: each write is its own transaction, and `reserve_virustotal` locks its own.
        self._db = sqlite3.connect(path, timeout=5, isolation_level=None)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS answers (source TEXT, key TEXT, result TEXT,"
            " detections INTEGER, checked_at TEXT, PRIMARY KEY (source, key))"
        )
        self._db.execute("CREATE TABLE IF NOT EXISTS virustotal_requests (at REAL)")

    def get(self, source: str, key: str, now: datetime) -> IntelResult | None:
        row = self._db.execute(
            "SELECT result, detections, checked_at FROM answers WHERE source = ? AND key = ?",
            (source, key),
        ).fetchone()
        if row is None:
            return None
        checked_at = datetime.fromisoformat(row[2])
        if now - checked_at > CACHE_TTL:
            return None
        return IntelResult(source=source, checked_at=checked_at, result=row[0], detections=row[1])

    def put(self, key: str, answer: IntelResult) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO answers VALUES (?, ?, ?, ?, ?)",
            (answer.source, key, answer.result, answer.detections, answer.checked_at.isoformat()),
        )

    def reserve_virustotal(self, now: Callable[[], datetime]) -> float | None:
        """Reserve one VirusTotal request: 0 when reserved, else the seconds to wait for the
        minute window, or None when the UTC day's requests are used. The check and the
        reservation are one transaction that holds the write lock, so two clients sharing this
        file cannot both take the last request. The clock is read once the lock is held: a wait
        for another writer must not record a time that has already gone by."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            moment = now()
            at = moment.timestamp()
            day_start = datetime(moment.year, moment.month, moment.day, tzinfo=UTC).timestamp()
            self._db.execute("DELETE FROM virustotal_requests WHERE at < ?", (day_start - 86_400,))
            [used] = self._db.execute(
                "SELECT COUNT(*) FROM virustotal_requests WHERE at >= ?", (day_start,)
            ).fetchone()
            if used >= VT_PER_DAY:
                return None
            recent = [row[0] for row in self._db.execute(
                "SELECT at FROM virustotal_requests WHERE at > ? ORDER BY at", (at - 60.0,)
            )]
            if len(recent) >= VT_PER_MINUTE:  # wait until the oldest of these is 60 s old
                return max(0.001, 60.0 - (at - recent[-VT_PER_MINUTE]))
            self._db.execute("INSERT INTO virustotal_requests VALUES (?)", (at,))
            return 0.0
        finally:
            self._db.execute("COMMIT")

    def close(self) -> None:
        self._db.close()


# --- Live lookups ----------------------------------------------------------------------------


def virustotal_url_id(url: str) -> str:
    """VirusTotal's identifier for a URL: base64url without padding."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _json(body: bytes) -> dict | None:
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


class LiveIntel:
    def __init__(
        self,
        cache: IntelCache,
        virustotal_key: str | None = None,
        abusech_key: str | None = None,
        *,
        fetcher: Fetcher | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._cache = cache
        self._keys = {"urlhaus": abusech_key or None, "virustotal": virustotal_key or None}
        self._fetcher = fetcher or Fetcher(INTEL_TIMEOUT)
        self._now, self._sleep = now, sleep
        self._virustotal_refused = False  # a 429: no more VirusTotal requests in this run
        # This run's answers, skipped and failed ones included, so no indicator is asked twice.
        self._seen: dict[tuple[str, str], IntelResult] = {}

    def lookup(self, kind: Kind, indicator: str) -> tuple[IntelResult, ...]:
        if kind == "file" and not _SHA256.fullmatch(indicator):
            return ()
        key = hashlib.sha256(f"{kind}\0{indicator}".encode()).hexdigest()
        answers = []
        for source in ("urlhaus", "virustotal"):
            if self._keys[source] is None:
                continue
            answer = self._seen.get((source, key)) or self._cache.get(source, key, self._now())
            if answer is None:
                ask = self._urlhaus if source == "urlhaus" else self._virustotal
                answer = ask(kind, indicator)
                if answer.result not in ("error", "not checked"):
                    self._cache.put(key, answer)
            self._seen[(source, key)] = answer
            answers.append(answer)
        return tuple(answers)

    def _answer(self, source: str, result: str, detections: int | None = None) -> IntelResult:
        return IntelResult(
            source=source, checked_at=self._now(), result=result, detections=detections
        )

    def _urlhaus(self, kind: Kind, indicator: str) -> IntelResult:
        endpoint, form = ("url/", {"url": indicator}) if kind == "url" else (
            "payload/", {"sha256_hash": indicator}
        )
        request = urllib.request.Request(
            URLHAUS + endpoint,
            data=urllib.parse.urlencode(form).encode("ascii"),
            headers={"Auth-Key": self._keys["urlhaus"], "User-Agent": "litir"},
            method="POST",
        )
        response = self._fetcher.fetch(request)
        if response is None:
            return self._answer("urlhaus", "error")
        if response.status == 429:
            return self._answer("urlhaus", "not checked")
        data = _json(response.body) if response.status == 200 else None
        status = data.get("query_status") if data else None
        if status == "ok":
            return self._answer("urlhaus", "listed")
        # URLhaus cannot hold a URL it calls invalid, so that URL is not listed either.
        if status in ("no_results", "invalid_url"):
            return self._answer("urlhaus", "not listed")
        return self._answer("urlhaus", "error")

    def _virustotal(self, kind: Kind, indicator: str) -> IntelResult:
        if self._virustotal_refused:
            return self._answer("virustotal", "not checked")
        # After a wait the time, and perhaps the UTC day, has changed, so ask again for a slot.
        while (wait := self._cache.reserve_virustotal(self._now)) != 0:
            if wait is None:  # the day's requests are used
                return self._answer("virustotal", "not checked")
            self._sleep(wait)
        path = f"files/{indicator}" if kind == "file" else f"urls/{virustotal_url_id(indicator)}"
        request = urllib.request.Request(
            VIRUSTOTAL + path,
            headers={"x-apikey": self._keys["virustotal"], "User-Agent": "litir"},
        )
        response = self._fetcher.fetch(request)
        if response is None:
            return self._answer("virustotal", "error")
        if response.status == 404:
            return self._answer("virustotal", "not listed")
        if response.status == 429:  # the quota is spent, perhaps by another run with the same key
            self._virustotal_refused = True
            return self._answer("virustotal", "not checked")
        data = _json(response.body) if response.status == 200 else None
        try:
            malicious = data["data"]["attributes"]["last_analysis_stats"]["malicious"]  # type: ignore[index]
        except (KeyError, TypeError):
            return self._answer("virustotal", "error")
        if not isinstance(malicious, int) or isinstance(malicious, bool) or malicious < 0:
            return self._answer("virustotal", "error")
        return self._answer("virustotal", "detected" if malicious else "no detections", malicious)


def from_env(cache_path: Path | str) -> LiveIntel | None:
    """A live client from VIRUSTOTAL_API_KEY and ABUSECH_AUTH_KEY, or None when neither is set.
    The cache at `cache_path` is opened only when a key is set: without one nothing is written."""
    virustotal = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    abusech = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if not virustotal and not abusech:
        return None
    return LiveIntel(IntelCache(cache_path), virustotal or None, abusech or None)


# --- Signals ---------------------------------------------------------------------------------


def indicators(email: ParsedEmail) -> list[tuple[Kind, str]]:
    """Every distinct link (at most urls.MAX_LINKS) and every attachment's SHA-256."""
    found: list[tuple[Kind, str]] = [("url", f.url) for f in urls._findings(email)[0]]
    hashes = dict.fromkeys(hashlib.sha256(a.payload).hexdigest() for a in email.attachments)
    return found + [("file", sha256) for sha256 in hashes]


def check(email: ParsedEmail, intel: Intel | None) -> dict[str, object]:
    """`urlhaus_listed` and the highest VirusTotal count over every link and attachment.

    Each is None when no lookup was made or no source gave an answer.
    """
    answers = (
        [a for kind, value in indicators(email) for a in intel.lookup(kind, value)] if intel else []
    )
    urlhaus = [a.result for a in answers if a.source == "urlhaus"]
    counts = [a.detections for a in answers if a.source == "virustotal" and a.detections is not None]
    listed = None
    if "listed" in urlhaus:
        listed = True
    elif "not listed" in urlhaus:
        listed = False
    return {"urlhaus_listed": listed, "virustotal_detections": max(counts) if counts else None}
