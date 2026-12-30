"""The verdict the engine writes for one email (task 4, `docs/data-model.md`).

The UI reads these as JSON, and in milestone 2 a local model fills the same schema, so the models
trust nothing they are given. Three settings do that (D-137):

- strict: no type coercion. "90" is not a score, and "true" is not a boolean.
- extra="forbid": an unknown field is an error, not something to drop without a trace.
- frozen: a verdict cannot change after it is built. Lists are tuples for the same reason.

The guarantee covers every field typed `Defanged`: no code path can build a verdict with a live
link in one of them (D-137). Since task 8 (D-142) that is every field whose text comes from the
email: the addresses and domains, and also the free text that can hold a domain (the display
name, a link's visible text, the Message-ID, the mismatch notes, the authentication details and
the receiver's header, and attachment file names). Those are defanged in full, so "Dr. Smith"
reads "Dr[.] Smith". Errors leave the input out of their message, and the names of unknown fields
too, because either can be the live link.
"""

import re
from datetime import datetime, timedelta
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
)

from litir.defang import DOTS, LIVE_SCHEME, URL_NOISE, raw_ipv6

_MARKERS = re.compile(r"\[\.\]|\[@\]|\[://\]")


def _check_defanged(value: str) -> str:
    # Check each stretch between the markers on its own. Deleting the markers instead would join
    # "java[.]script:" into "javascript:", a scheme that is not in the text.
    for span in _MARKERS.split(value):
        span = URL_NOISE.sub("", span)
        if (
            "://" in span
            or "@" in span
            or any(dot in span for dot in DOTS)
            or LIVE_SCHEME.search(span)
            or raw_ipv6(span)
        ):
            # The message must not quote the value: it is the live link this check exists to stop.
            raise ValueError("not defanged: a scheme, a dot, an @ or an IPv6 colon is not in brackets")
    return value


def _check_utc(value: datetime) -> datetime:
    if value.utcoffset() != timedelta(0):
        raise ValueError("must be in UTC")
    return value


Defanged = Annotated[str, AfterValidator(_check_defanged)]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
UtcTimestamp = Annotated[AwareDatetime, AfterValidator(_check_utc)]
Count = Annotated[int, Field(ge=0)]


def _withhold_unknown_names(
    error: ValidationError, title: str, input_type: str = "python"
) -> ValidationError:
    """The same errors, with the name of each unknown field replaced: the name can be a live link."""
    details = error.errors()
    if not any(d["type"] == "extra_forbidden" for d in details):
        return error
    line_errors = []
    for d in details:
        if d["type"] == "extra_forbidden":
            line_errors.append(
                {"type": "extra_forbidden", "loc": (*d["loc"][:-1], "<unknown field>"), "input": None}
            )
        else:
            kept = {"type": d["type"], "loc": d["loc"], "input": d["input"]}
            line_errors.append({**kept, "ctx": d["ctx"]} if "ctx" in d else kept)
    return ValidationError.from_exception_data(title, line_errors, input_type, hide_input=True)


def _validate(cls: type, input_type: str, method, *args, **kwargs):
    try:
        return method(*args, **kwargs)
    except ValidationError as error:
        withheld = _withhold_unknown_names(error, cls.__name__, input_type)
    raise withheld  # outside the except block, so the original error is not kept as its context


class _Withholding(type(BaseModel)):
    """Catches the errors of `Model(...)`. A metaclass, because a model with its own __init__
    makes pydantic validate nested JSON in Python mode, where a JSON list is not a tuple."""

    def __call__(cls, *args, **kwargs):
        return _validate(cls, "python", super().__call__, *args, **kwargs)


class _Model(BaseModel, metaclass=_Withholding):
    model_config = ConfigDict(
        strict=True,
        extra="forbid",  # so a built model has no extras dict that code could change
        frozen=True,
        hide_input_in_errors=True,  # a ValidationError never prints the rejected value
    )

    # pydantic's "extra_forbidden" error names the unknown key, and the key can be a live link.
    # Every way in renames it. A nested model is validated by its parent's call, so it is covered.
    @classmethod
    def model_validate(cls, *args, **kwargs):
        return _validate(cls, "python", super().model_validate, *args, **kwargs)

    @classmethod
    def model_validate_json(cls, *args, **kwargs):
        return _validate(cls, "json", super().model_validate_json, *args, **kwargs)

    @classmethod
    def model_validate_strings(cls, *args, **kwargs):
        return _validate(cls, "python", super().model_validate_strings, *args, **kwargs)


class RuleHit(_Model):
    rule_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    weight: int  # range set with the rules format (task 5)
    reason: str = Field(min_length=1)  # one sentence that names the evidence
    # Phishing; .001 by attachment, .002 by link. The parent is for a sender-only rule (D-138).
    attack_technique: Literal["T1566", "T1566.001", "T1566.002"]


class AuthCheck(_Model):
    result: Literal["pass", "fail", "none", "error"]
    detail: Defanged


class AuthResults(_Model):
    spf: AuthCheck
    dkim: AuthCheck
    dmarc: AuthCheck
    arc: AuthCheck
    # The receiving server's own Authentication-Results header, kept apart: it can disagree.
    receiver_header: Defanged | None


class SenderSignals(_Model):
    from_address: Defanged | None
    display_name: Defanged | None
    reply_to: Defanged | None
    return_path: Defanged | None
    mismatches: tuple[Defanged, ...]
    lookalike_of: Defanged | None  # a watchlist domain
    domain_age_days: Count | None  # None when RDAP has no answer


class IntelResult(_Model):
    # Task 10 (D-145). `result` is one of Litir's own words; no text from the service is kept.
    source: Literal["urlhaus", "virustotal"]
    checked_at: UtcTimestamp
    result: Literal["listed", "not listed", "detected", "no detections", "not checked", "error"]
    detections: Count | None = None  # VirusTotal engines that call it malicious


class UrlFinding(_Model):
    defanged_url: Defanged
    visible_text: Defanged | None
    text_href_mismatch: bool
    shortener: bool
    free_hosting: bool
    intel: tuple[IntelResult, ...]


class AttachmentFinding(_Model):
    filename: Defanged | None  # direction controls written out ("<U+202E>"), then defanged
    sha256: Sha256
    declared_type: Defanged | None  # the sender's Content-Type, so attacker text (D-143)
    real_type: str | None  # from the bytes, such as "executable (.exe)"
    executable: bool  # a program or script, by its bytes or its name, or a name inside its ZIP
    double_extension: bool  # "invoice.pdf.exe", its own name or one inside its ZIP
    rtlo_filename: bool  # a direction control in its name or in one inside its ZIP
    type_mismatch: bool
    macros: bool
    yara_hits: tuple[str, ...]
    extracted_text_chars: Count  # the text itself stays out of the verdict
    archive_entries: tuple[Defanged, ...]  # names inside a ZIP, one level, at most 50
    encrypted_archive: bool
    scan_incomplete: bool  # a check could not finish (see docs/data-model.md)
    intel: tuple[IntelResult, ...]  # the SHA-256 looked up (task 10)


class Ioc(_Model):
    kind: Literal["url", "domain", "ip", "sha256", "email"]
    value: Defanged
    source_field: str = Field(min_length=1)


class Verdict(_Model):
    # SHA-256 of the raw bytes. The Message-ID header is attacker-controlled, so it is not the key.
    message_id: Sha256
    header_message_id: Defanged | None
    # The first Subject header: decoded, on one line, direction controls written out ("<U+202E>"),
    # then defanged. None when there is no Subject header.
    subject: Defanged | None
    # The first Date header, in UTC. The sender writes it, so it can be wrong or in the future.
    # None when there is no Date header or it cannot be read.
    sent_at: UtcTimestamp | None
    analysed_at: UtcTimestamp
    engine_version: str = Field(min_length=1)
    # The parser limit that stopped the read ("size", "depth" or "parts"), or None. When set, no
    # body, link or attachment was read, so empty lists mean "not checked", not "none".
    parse_limit: Literal["size", "depth", "parts"] | None
    score: int = Field(ge=0, le=100)
    label: Literal["phishing", "suspicious", "clean"]
    rules_fired: tuple[RuleHit, ...]
    auth: AuthResults
    sender: SenderSignals
    urls: tuple[UrlFinding, ...]
    attachments: tuple[AttachmentFinding, ...]
    iocs: tuple[Ioc, ...]
