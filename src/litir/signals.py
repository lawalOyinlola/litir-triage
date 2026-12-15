"""Signals: the named facts that rules test (task 5, D-138).

A rule names a field from `FIELDS`, so a typo in a rule fails when the rules load instead of
never firing. Tasks 6 to 10 add fields here. A field the email does not have is None.
"""

import yara_x

from litir import attachments, urls
from litir.intel import Intel
from litir.intel import check as intel_check
from litir.parse import ParsedEmail
from litir.sender import Brand, check
from litir.verdict import AuthResults

FIELDS: dict[str, type] = {
    # From `parse.py`: True when a size, depth or part limit stopped the parser, so no body or
    # attachment was read and every check below saw an empty email.
    "email.parse_limit_hit": bool,
    "sender.from_domain": str,  # lower case, in its ASCII (punycode) form
    # Task 7, from `sender.py`. The two domains are watchlist entries; None when nothing matched.
    "sender.lookalike_of": str,  # the watchlist domain the From domain imitates
    "sender.impersonated_brand": str,  # the brand the display name names, from another domain
    # True or False; None when the header is missing (no Reply-To, or no address in the name).
    "sender.reply_to_differs": bool,
    "sender.return_path_differs": bool,
    "sender.name_address_differs": bool,
    # Days since the From organisational domain was registered (RDAP); None when not looked up.
    "sender.domain_age_days": int,
    # Task 8, from `urls.py`: True when any link in the body has it; None when there is no link.
    "urls.text_href_mismatch": bool,  # the link text names another organisation's domain
    "urls.shortener": bool,
    "urls.free_hosting": bool,  # a file host, or a subdomain anyone can get
    # Task 9, from `attachments.py`: True when any attachment, or any name inside a ZIP, has it;
    # None when there is no attachment.
    "attachments.executable": bool,  # by its bytes or its extension
    "attachments.double_extension": bool,  # "invoice.pdf.exe"
    "attachments.rtlo_filename": bool,  # a direction control in the name
    "attachments.type_mismatch": bool,  # the name or declared type claims another kind of file
    "attachments.macros": bool,  # VBA or Excel 4
    "attachments.yara_match": bool,  # any rule in rules/yara/
    "attachments.encrypted_archive": bool,
    "attachments.scan_incomplete": bool,  # a check could not finish, so the file was not seen in full
    # Task 10, from `intel.py`, over every link and attachment hash; None when nothing was asked
    # or no source answered.
    "intel.urlhaus_listed": bool,
    "intel.virustotal_detections": int,  # the highest count of engines that call one malicious
    # pass, fail, none or error (task 6); None when authentication was not checked.
    "auth.spf": str,
    "auth.dkim": str,
    "auth.dmarc": str,
    "auth.arc": str,
}


def extract(
    email: ParsedEmail,
    auth: AuthResults | None = None,
    watchlist: tuple[Brand, ...] = (),
    domain_age_days: int | None = None,  # from `rdap.domain_age_days`, which the CLI decides on
    yara_rules: yara_x.Rules | None = None,  # from `attachments.load_yara`; None scans nothing
    intel: Intel | None = None,  # from `intel.from_env`, which the CLI decides on; None asks nothing
    scanned: tuple | None = None,  # from `attachments.scan`, to reuse a scan already made
) -> dict[str, object]:
    sender = check(email, watchlist)
    links = urls.check(email)
    files = attachments.check(email, yara_rules, scanned)
    lookups = intel_check(email, intel)
    return {
        "email.parse_limit_hit": email.limit_hit is not None,
        "sender.from_domain": sender["from_domain"],
        "sender.lookalike_of": sender["lookalike_of"],
        "sender.impersonated_brand": sender["impersonated_brand"],
        "sender.reply_to_differs": sender["reply_to_differs"],
        "sender.return_path_differs": sender["return_path_differs"],
        "sender.name_address_differs": sender["name_address_differs"],
        "sender.domain_age_days": domain_age_days,
        "urls.text_href_mismatch": links["text_href_mismatch"],
        "urls.shortener": links["shortener"],
        "urls.free_hosting": links["free_hosting"],
        **{f"attachments.{key}": value for key, value in files.items()},
        **{f"intel.{key}": value for key, value in lookups.items()},
        "auth.spf": auth.spf.result if auth else None,
        "auth.dkim": auth.dkim.result if auth else None,
        "auth.dmarc": auth.dmarc.result if auth else None,
        "auth.arc": auth.arc.result if auth else None,
    }
