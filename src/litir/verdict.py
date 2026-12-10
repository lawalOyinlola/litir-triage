"""The verdict the engine writes for one email (task 4, `docs/data-model.md`).

The UI reads these as JSON, and in milestone 2 a local model fills the same schema, so the models
trust nothing they are given. Three settings do that (D-137):

- strict: no type coercion. "90" is not a score, and "true" is not a boolean.
- extra="forbid": an unknown field is an error, not something to drop without a trace.
- frozen: a verdict cannot change after it is built. Lists are tuples for the same reason.

Every URL, domain and address field uses `Defanged`, so no code path can build a verdict that
holds a live link (D-137). Errors leave the input out of their message, because the input can be
the live link.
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
    model_validator,
)

# Dots that IDNA treats as label separators: a browser or a chat app can still link
# "evil。test", so a value with any of them is still live.
_DOTS = (".", "。", "．", "｡")
# A browser opens "https:host" with no slashes, and an IPv6 host has no dot to catch, so a live
# scheme is refused on its own. "hxxps" and "hxxps[://]" do not match.
_LIVE_SCHEME = re.compile(
    r"(?<![a-z0-9+.-])(?:https?|ftps?|wss?|file|javascript|vbscript|data|mailto):", re.IGNORECASE
)


def _check_defanged(value: str) -> str:
    rest = value.replace("[.]", "").replace("[@]", "").replace("[://]", "")
    rest = re.sub(r"[\t\n\r]", "", rest)  # a browser drops these inside a URL ("ht\ttps:")
    if (
        "://" in rest
        or "@" in rest
        or any(dot in rest for dot in _DOTS)
        or _LIVE_SCHEME.search(rest)
    ):
        # The message must not quote the value: it is the live link this check exists to stop.
        raise ValueError("not defanged: a scheme, a dot or an @ is not in brackets")
    return value


def _check_utc(value: datetime) -> datetime:
    if value.utcoffset() != timedelta(0):
        raise ValueError("must be in UTC")
    return value


Defanged = Annotated[str, AfterValidator(_check_defanged)]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
UtcTimestamp = Annotated[AwareDatetime, AfterValidator(_check_utc)]
Count = Annotated[int, Field(ge=0)]


class _Model(BaseModel):
    model_config = ConfigDict(
        strict=True,
        # Unknown fields are refused by the check below, not by extra="forbid": that error names
        # the unknown key, and the key can be a live link. The schema still says "no extras".
        extra="allow",
        json_schema_extra={"additionalProperties": False},
        frozen=True,
        hide_input_in_errors=True,  # a ValidationError never prints the rejected value
    )

    @model_validator(mode="after")
    def _no_unknown_fields(self) -> "_Model":
        if self.model_extra:
            raise ValueError(f"{len(self.model_extra)} unknown field(s); names withheld")
        return self


class RuleHit(_Model):
    rule_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    weight: int  # range set with the rules format (task 5)
    reason: str = Field(min_length=1)  # one sentence that names the evidence
    # Phishing; .001 by attachment, .002 by link. The parent is for a sender-only rule (D-138).
    attack_technique: Literal["T1566", "T1566.001", "T1566.002"]


class AuthCheck(_Model):
    result: Literal["pass", "fail", "none", "error"]
    detail: str


class AuthResults(_Model):
    spf: AuthCheck
    dkim: AuthCheck
    dmarc: AuthCheck
    arc: AuthCheck
    # The receiving server's own Authentication-Results header, kept apart: it can disagree.
    receiver_header: str | None


class SenderSignals(_Model):
    from_address: Defanged | None
    display_name: str | None
    reply_to: Defanged | None
    return_path: Defanged | None
    mismatches: tuple[str, ...]
    lookalike_of: Defanged | None  # a watchlist domain
    domain_age_days: Count | None  # None when RDAP has no answer


class IntelResult(_Model):
    source: str = Field(min_length=1)  # the source names are set in task 10
    checked_at: UtcTimestamp
    result: str


class UrlFinding(_Model):
    defanged_url: Defanged
    visible_text: str | None
    text_href_mismatch: bool
    shortener: bool
    free_hosting: bool
    intel: tuple[IntelResult, ...]


class AttachmentFinding(_Model):
    filename: str | None  # as sent; escaping right-to-left overrides is task 9
    sha256: Sha256
    declared_type: str | None
    real_type: str | None
    type_mismatch: bool
    macros: bool
    yara_hits: tuple[str, ...]
    extracted_text_chars: Count  # the text itself stays out of the verdict


class Ioc(_Model):
    kind: Literal["url", "domain", "ip", "sha256", "email"]
    value: Defanged
    source_field: str = Field(min_length=1)


class Verdict(_Model):
    # SHA-256 of the raw bytes. The Message-ID header is attacker-controlled, so it is not the key.
    message_id: Sha256
    header_message_id: str | None
    analysed_at: UtcTimestamp
    engine_version: str = Field(min_length=1)
    score: int = Field(ge=0, le=100)
    label: Literal["phishing", "suspicious", "clean"]
    rules_fired: tuple[RuleHit, ...]
    auth: AuthResults
    sender: SenderSignals
    urls: tuple[UrlFinding, ...]
    attachments: tuple[AttachmentFinding, ...]
    iocs: tuple[Ioc, ...]
