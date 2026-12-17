"""Write the benign set: 30 synthetic legitimate emails in corpus/benign/ (task 12, D-148).

    uv run python scripts/make_benign.py [--out FOLDER]

The set measures the false-positive rate. Two thirds is everyday mail; one third is legitimate
mail that looks like phishing to a rule (a Reply-To on a help desk's domain, a bulk sender's
bounce address, click-tracking links, a locked bank statement, an e-invoice with an embedded
file). Every sender, link and address uses a reserved name (D-135): `.test` (RFC 6761) for the
fictional organisations, and `example.com`, `example.net` and `example.org` (RFC 2606) for
shared services. Real brands appear only in body text, where real mail names them.

The output is the same bytes on every run: fixed dates, IDs and MIME boundaries, ZIP entries
stored and dated, the PDF file IDs fixed, and the PNG written without compression. A test
rebuilds the set and compares it with the committed files, so a hand edit or a drift fails.
"""

import argparse
import base64
import hashlib
import io
import struct
import zlib
from pathlib import Path
from unittest import mock

import pypdf

ROOT = Path(__file__).resolve().parent.parent
RECEIVER = "mx.sigkollect.test"  # as in receiver.example.yml


# --- MIME ------------------------------------------------------------------------------------

Part = tuple[list[tuple[str, str]], bytes]  # headers and body, both already encoded


def text(body: str, subtype: str = "plain") -> Part:
    body = body.strip("\n") + "\n"
    assert body.isascii() and max(len(line) for line in body.splitlines()) < 900
    return [
        ("Content-Type", f'text/{subtype}; charset="us-ascii"'),
        ("Content-Transfer-Encoding", "7bit"),
    ], body.replace("\n", "\r\n").encode()


def wrapped_base64(payload: bytes) -> bytes:
    encoded = base64.b64encode(payload).decode()
    return "".join(encoded[i : i + 76] + "\r\n" for i in range(0, len(encoded), 76)).encode()


def attachment(content_type: str, payload: bytes, filename: str, inline_id: str = "") -> Part:
    headers = [("Content-Type", f'{content_type}; name="{filename}"')]
    if inline_id:
        headers += [("Content-ID", f"<{inline_id}>"), ("Content-Disposition", f'inline; filename="{filename}"')]
    else:
        headers.append(("Content-Disposition", f'attachment; filename="{filename}"'))
    headers.append(("Content-Transfer-Encoding", "base64"))
    return headers, wrapped_base64(payload)


def multipart(subtype: str, boundary: str, *parts: Part) -> Part:
    body = b""
    for headers, content in parts:
        body += f"--{boundary}\r\n".encode() + _header_block(headers) + b"\r\n" + content
    body += f"--{boundary}--\r\n".encode()
    return [("Content-Type", f'multipart/{subtype}; boundary="{boundary}"')], body


def _header_block(headers: list[tuple[str, str]]) -> bytes:
    return "".join(f"{name}: {value}\r\n" for name, value in headers).encode()


def received(sender_host: str, sender_ip: str, stamp: str, relay: str = "") -> list[tuple[str, str]]:
    """The receiver's MX line on top; a relay line under it when the sender used one."""
    lines = [(
        "Received",
        (
            f"from {relay or sender_host} ({relay or sender_host} [{sender_ip}])\r\n"
            f"\tby {RECEIVER} with ESMTPS id {hashlib.sha256(stamp.encode()).hexdigest()[:12]};\r\n"
            f"\t{stamp}"
        ),
    )]
    if relay:
        lines.append(("Received", f"from {sender_host} (localhost [127.0.0.1])\r\n\tby {relay}; {stamp}"))
    return lines


def email(
    *,
    sender: str,
    to: str,
    subject: str,
    stamp: str,  # "Fri, 11 Dec 2026 09:14:03 +0000"
    message_id: str,
    body: Part,
    sender_ip: str,
    relay: str = "",
    return_path: str = "",
    extra: tuple[tuple[str, str], ...] = (),
) -> bytes:
    address = sender.rsplit("<", 1)[-1].rstrip(">")
    host = "mail." + address.rsplit("@", 1)[1]
    headers = [
        ("Return-Path", f"<{return_path or address}>"),
        *received(host, sender_ip, stamp, relay),
        ("From", sender),
        ("To", to),
        ("Subject", subject),
        ("Date", stamp),
        ("Message-ID", f"<{message_id}>"),
        *extra,
        ("MIME-Version", "1.0"),
        *body[0],
    ]
    return _header_block(headers) + b"\r\n" + body[1]


# --- Files -----------------------------------------------------------------------------------


def _pdf_string(line: str) -> str:
    return "(" + line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)") + ")"


def pdf(title: str, lines: list[str], embedded: tuple[str, bytes] | None = None) -> bytes:
    """A one-page PDF with lines of Helvetica, and optionally one embedded file (a mock e-invoice XML)."""
    content = "BT /F1 11 Tf 56 780 Td 15 TL " + " ".join(
        f"{_pdf_string(line)} Tj T*" for line in [title, "", *lines]
    ) + " ET"
    objects = [
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 5 0 R"
            " /Resources << /Font << /F1 4 0 R >> >> >>"
        ),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Length {len(content)} >>\nstream\n{content}\nendstream",
    ]
    names = ""
    if embedded:
        name, data = embedded
        objects.append(
            f"<< /Type /EmbeddedFile /Subtype /text#2Fxml /Length {len(data)} >>\n"
            f"stream\n{data.decode()}\nendstream"
        )
        objects.append(
            f"<< /Type /Filespec /F ({name}) /UF ({name}) /AFRelationship /Data"
            " /EF << /F 6 0 R >> >>"
        )
        names = " /Names << /EmbeddedFiles << /Names [(" + name + ") 7 0 R] >> >> /AF [7 0 R]"
    objects.insert(0, f"<< /Type /Catalog /Pages 2 0 R{names} >>")
    out = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"
    offsets = []
    for n, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{n} 0 obj\n{body}\nendobj\n".encode()
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    out += "".join(f"{o:010d} 00000 n \n" for o in offsets).encode()
    file_id = hashlib.md5(title.encode(), usedforsecurity=False).hexdigest()  # the PDF /ID, not security
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /ID [<{file_id}> <{file_id}>]"
        f" /Info << /Title {_pdf_string(title)} >> >>\nstartxref\n{xref}\n%%EOF\n"
    ).encode()
    return out


def locked_pdf(plain: bytes, password: str) -> bytes:
    """`plain` encrypted with RC4-128, as many banks still send statements. pypdf draws the file
    ID from `secrets`; a fixed one keeps the bytes the same on every run."""
    writer = pypdf.PdfWriter(clone_from=pypdf.PdfReader(io.BytesIO(plain)))
    with mock.patch("pypdf._writer.secrets.token_bytes", lambda n: b"\x5a" * n):
        writer.encrypt(user_password=password, owner_password=password + "-owner", algorithm="RC4-128")
        out = io.BytesIO()
        writer.write(out)
    return out.getvalue()


_ZIP_TIME = (2026, 12, 10, 9, 0, 0)


def _dos_time() -> tuple[int, int]:
    y, mo, d, h, mi, s = _ZIP_TIME
    return (h << 11) | (mi << 5) | (s // 2), ((y - 1980) << 9) | (mo << 5) | d


_CRC_TABLE = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = (_c >> 1) ^ 0xEDB88320 if _c & 1 else _c >> 1
    _CRC_TABLE.append(_c)


def _zipcrypto(data: bytes, password: bytes, check: int) -> bytes:
    """Traditional PKWARE encryption (APPNOTE 6.1), which `zipfile` reads but cannot write."""
    keys = [0x12345678, 0x23456789, 0x34567890]

    def crc(value: int, byte: int) -> int:
        return (value >> 8) ^ _CRC_TABLE[(value ^ byte) & 0xFF]

    def update(byte: int) -> None:
        keys[0] = crc(keys[0], byte)
        keys[1] = ((keys[1] + (keys[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = crc(keys[2], keys[1] >> 24)

    def stream() -> int:
        temp = (keys[2] | 2) & 0xFFFF
        return ((temp * (temp ^ 1)) >> 8) & 0xFF

    for byte in password:
        update(byte)
    header = hashlib.sha256(password).digest()[:11] + bytes([check])  # fixed, not random
    out = bytearray()
    for byte in header + data:
        out.append(byte ^ stream())
        update(byte)
    return bytes(out)


def zip_stored(files: list[tuple[str, bytes]], password: bytes = b"") -> bytes:
    """A ZIP with every entry stored (no compression, so no zlib version changes the bytes) and
    dated 10 December 2026; each entry encrypted when a password is given."""
    dos_time, dos_date = _dos_time()
    flags = 1 if password else 0
    local, central = b"", b""
    for name, data in files:
        crc = zlib.crc32(data)
        body = _zipcrypto(data, password, crc >> 24) if password else data
        fields = struct.pack(
            "<HHHHHIII", 20, flags, 0, dos_time, dos_date, crc, len(body), len(data)
        )
        raw = name.encode()
        central += (
            b"PK\x01\x02" + struct.pack("<H", 20) + fields
            + struct.pack("<HHHHHII", len(raw), 0, 0, 0, 0, 0, len(local)) + raw
        )
        local += b"PK\x03\x04" + fields + struct.pack("<HH", len(raw), 0) + raw + body
    end = b"PK\x05\x06" + struct.pack(
        "<HHHHIIH", 0, 0, len(files), len(files), len(central), len(local), 0
    )
    return local + central + end


def docx(paragraphs: list[str]) -> bytes:
    """The three parts Word needs; no macros."""
    body = "".join(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs)
    return zip_stored([
        ("[Content_Types].xml", (
         b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
         b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
         b'<Default Extension="xml" ContentType="application/xml"/>'
         b'<Override PartName="/word/document.xml" ContentType="application/'
         b'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')),
        ("_rels/.rels", (
         b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
         b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
         b'relationships/officeDocument" Target="word/document.xml"/></Relationships>')),
        ("word/document.xml", (
         '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
         '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
         f"<w:body>{body}</w:body></w:document>").encode()),
    ])


def png(width: int, height: int, rgb: tuple[int, int, int]) -> bytes:
    """A flat-colour PNG. The zlib stream is written by hand as one stored block."""
    raw = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))
    stored = b"\x78\x01\x01" + struct.pack("<HH", len(raw), len(raw) ^ 0xFFFF) + raw
    stored += struct.pack(">I", zlib.adler32(raw))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", stored) + chunk(b"IEND", b"")


def ics(uid: str, summary: str, start: str, end: str, organiser: str, attendee: str, where: str) -> bytes:
    lines = [
        "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//SigKollect//Calendar//EN", "METHOD:REQUEST",
        "BEGIN:VEVENT", f"UID:{uid}", "DTSTAMP:20261210T080000Z", f"DTSTART:{start}",
        f"DTEND:{end}", f"SUMMARY:{summary}", f"LOCATION:{where}",
        f"ORGANIZER;CN=Kemi Adebayo:mailto:{organiser}",
        f"ATTENDEE;RSVP=TRUE;PARTSTAT=NEEDS-ACTION:mailto:{attendee}",
        "END:VEVENT", "END:VCALENDAR",
    ]
    return ("\r\n".join(lines) + "\r\n").encode()


# --- The emails ------------------------------------------------------------------------------

STAFF = "Tolu Adeyemi <tolu.adeyemi@sigkollect.test>"
# A mock of a Factur-X invoice: the shape of the UN/CEFACT Cross Industry Invoice, with the same
# invoice number, parties and total as the PDF, but not a conforming Factur-X file (that needs
# PDF/A-3 and the profile's required fields). The rule fires on the embedded file, not its content.
FACTURX = b"""<?xml version="1.0" encoding="UTF-8"?>
<rsm:CrossIndustryInvoice
    xmlns:rsm="urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100"
    xmlns:ram="urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100">
  <rsm:ExchangedDocument><ram:ID>BL-2026-1187</ram:ID><ram:TypeCode>380</ram:TypeCode></rsm:ExchangedDocument>
  <rsm:SupplyChainTradeTransaction>
    <ram:ApplicableHeaderTradeAgreement>
      <ram:SellerTradeParty><ram:Name>Brightline Supplies</ram:Name></ram:SellerTradeParty>
      <ram:BuyerTradeParty><ram:Name>SigKollect Limited</ram:Name></ram:BuyerTradeParty>
    </ram:ApplicableHeaderTradeAgreement>
    <ram:ApplicableHeaderTradeSettlement>
      <ram:InvoiceCurrencyCode>NGN</ram:InvoiceCurrencyCode>
      <ram:SpecifiedTradeSettlementHeaderMonetarySummation>
        <ram:GrandTotalAmount>48000.00</ram:GrandTotalAmount>
      </ram:SpecifiedTradeSettlementHeaderMonetarySummation>
    </ram:ApplicableHeaderTradeSettlement>
  </rsm:SupplyChainTradeTransaction>
</rsm:CrossIndustryInvoice>
"""


def everyday() -> dict[str, bytes]:
    """Twenty emails of the kind an inbox gets every week."""
    m = {}
    m["order_receipt"] = email(
        sender="Kora Market <orders@koramarket.test>", to=STAFF,
        subject="Your Kora Market order KM-48213 is confirmed",
        stamp="Mon, 07 Dec 2026 10:02:11 +0100", message_id="km48213.receipt@koramarket.test",
        sender_ip="198.51.100.21", return_path="bounces@mail.koramarket.test",
        body=multipart("alternative", "km-alt-48213", text("""
Hi Tolu,

Thanks for your order. We will email you again when it ships.

Order KM-48213
1 x Desk lamp, warm white      NGN 18,500
1 x USB-C cable, 2 m           NGN 4,200
Delivery                       NGN 2,000
Total                          NGN 24,700
Paid with PayPal.

View your order: https://www.koramarket.test/account/orders/KM-48213

Kora Market, 12 Adeola Odeku Street, Lagos
"""), text("""
<html><body style="font-family:Arial,sans-serif">
<p>Hi Tolu,</p>
<p>Thanks for your order. We will email you again when it ships.</p>
<table><tr><td>1 x Desk lamp, warm white</td><td>NGN 18,500</td></tr>
<tr><td>1 x USB-C cable, 2 m</td><td>NGN 4,200</td></tr>
<tr><td>Delivery</td><td>NGN 2,000</td></tr>
<tr><td><b>Total</b></td><td><b>NGN 24,700</b></td></tr></table>
<p>Paid with PayPal.</p>
<p><a href="https://www.koramarket.test/account/orders/KM-48213">View your order</a></p>
<p style="color:#777">Kora Market, 12 Adeola Odeku Street, Lagos</p>
</body></html>
""", "html")),
    )
    m["shipping_update"] = email(
        sender="Swift Parcel <tracking@swiftparcel.test>", to=STAFF,
        subject="Your parcel SP7730192 is out for delivery",
        stamp="Wed, 09 Dec 2026 07:41:55 +0100", message_id="sp7730192.out@swiftparcel.test",
        sender_ip="203.0.113.40",
        body=multipart("alternative", "sp-alt-7730192", text("""
Your parcel from Kora Market is out for delivery today between 10:00 and 14:00.

Tracking number: SP7730192
Track it: https://swiftparcel.test/track/SP7730192

If nobody is in, the driver will leave a card and try again tomorrow.
"""), text("""
<html><body>
<p>Your parcel from Kora Market is out for delivery today between 10:00 and 14:00.</p>
<p>Tracking number: <b>SP7730192</b><br>
<a href="https://swiftparcel.test/track/SP7730192">https://swiftparcel.test/track/SP7730192</a></p>
<p>If nobody is in, the driver will leave a card and try again tomorrow.</p>
</body></html>
""", "html")),
    )
    m["newsletter_monthly"] = email(
        sender="The Ledger Weekly <newsletter@ledgerweekly.test>", to=STAFF,
        subject="The Ledger Weekly: what the new tax rules mean for small firms",
        stamp="Thu, 03 Dec 2026 06:00:00 +0100", message_id="lw-2026-49@ledgerweekly.test",
        sender_ip="198.51.100.77", return_path="bounce@lists.ledgerweekly.test",
        extra=(
            ("List-Unsubscribe", "<https://ledgerweekly.test/unsubscribe?u=4471>"),
            ("List-Unsubscribe-Post", "List-Unsubscribe=One-Click"),
        ),
        body=multipart("related", "lw-rel-49", multipart("alternative", "lw-alt-49", text("""
THE LEDGER WEEKLY

What the new tax rules mean for small firms
https://ledgerweekly.test/2026/12/tax-rules-small-firms

Three questions to ask your accountant before January
https://ledgerweekly.test/2026/12/three-questions

Unsubscribe: https://ledgerweekly.test/unsubscribe?u=4471
"""), text("""
<html><body>
<p><img src="cid:logo@ledgerweekly.test" alt="The Ledger Weekly" width="120"></p>
<h2><a href="https://ledgerweekly.test/2026/12/tax-rules-small-firms">What the new tax rules mean for small firms</a></h2>
<p><a href="https://ledgerweekly.test/2026/12/three-questions">Three questions to ask your accountant before January</a></p>
<p style="font-size:11px"><a href="https://ledgerweekly.test/unsubscribe?u=4471">Unsubscribe</a></p>
</body></html>
""", "html")), attachment("image/png", png(12, 4, (20, 60, 40)), "logo.png", "logo@ledgerweekly.test")),
    )
    m["password_reset"] = email(
        sender="Tally <no-reply@tallyapp.test>", to=STAFF,
        subject="Reset your Tally password",
        stamp="Tue, 08 Dec 2026 14:22:09 +0100", message_id="reset-91c2@tallyapp.test",
        sender_ip="203.0.113.12",
        body=text("""
Hi Tolu,

Someone asked to reset the password for your Tally account. If it was you, use this link
within 30 minutes:

https://app.tallyapp.test/reset?token=9f1c2e7a

If it was not you, ignore this email. Your password stays the same.

The Tally team
"""),
    )
    m["two_factor_code"] = email(
        sender="Tally <no-reply@tallyapp.test>", to=STAFF,
        subject="Your Tally sign-in code",
        stamp="Tue, 08 Dec 2026 14:25:40 +0100", message_id="otp-4e81@tallyapp.test",
        sender_ip="203.0.113.12",
        body=text("""
Your sign-in code is 482913. It expires in 10 minutes.

Tally will never ask you for this code by phone or email.
"""),
    )
    m["account_security_alert"] = email(
        sender="Tally <security@tallyapp.test>", to=STAFF,
        subject="New sign-in to your Tally account",
        stamp="Tue, 08 Dec 2026 14:26:02 +0100", message_id="signin-77aa@tallyapp.test",
        sender_ip="203.0.113.12",
        body=text("""
We noticed a new sign-in to your Tally account.

When: 8 December 2026, 14:25 WAT
Device: Chrome on Windows
Where: Lagos, Nigeria (approximate)

If this was you, there is nothing to do.
If it was not, change your password now: https://app.tallyapp.test/security
"""),
    )
    m["bank_statement_ready"] = email(
        sender="Harbour Bank <alerts@harbourbank.test>", to=STAFF,
        subject="Your November statement is ready",
        stamp="Tue, 01 Dec 2026 08:00:00 +0100", message_id="stmt-2026-11@harbourbank.test",
        sender_ip="198.51.100.5",
        body=text("""
Dear Tolu Adeyemi,

Your statement for November 2026 is ready. Sign in to online banking to view it:
https://online.harbourbank.test/statements

For your security, we never include links that ask for your PIN or password.

Harbour Bank
"""),
    )
    m["subscription_renewal"] = email(
        sender="Reelbox <billing@reelbox.test>", to=STAFF,
        subject="Your Reelbox plan renews in 7 days",
        stamp="Fri, 04 Dec 2026 09:30:00 +0100", message_id="renew-20261211@reelbox.test",
        sender_ip="203.0.113.88",
        body=text("""
Hi Tolu,

Your Standard plan renews on 11 December 2026 for NGN 4,400. The card ending 4417 will be
charged.

To change your plan or card: https://www.reelbox.test/account/billing

Reelbox
"""),
    )
    m["hr_policy_notice"] = email(
        sender="SigKollect People Team <people@sigkollect.test>", to="All staff <staff@sigkollect.test>",
        subject="Updated leave policy for 2027",
        stamp="Mon, 07 Dec 2026 11:00:00 +0100", message_id="hr-leave-2027@sigkollect.test",
        sender_ip="192.0.2.30",
        body=multipart("mixed", "hr-mix-2027", text("""
Hello everyone,

The leave policy for 2027 is attached. The main change: you can now carry over up to five
unused days into the first quarter.

Questions to the People Team, as always.

Kemi Adebayo
People Team
"""), attachment(
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            docx(["Leave policy 2027", "Carry-over: up to five days, used by 31 March."]),
            "Leave-policy-2027.docx",
        )),
    )
    m["it_maintenance_notice"] = email(
        sender="SigKollect IT <it@sigkollect.test>", to="All staff <staff@sigkollect.test>",
        subject="Planned maintenance on Saturday 12 December",
        stamp="Wed, 09 Dec 2026 16:00:00 +0100", message_id="it-maint-1212@sigkollect.test",
        sender_ip="192.0.2.30",
        body=text("""
Hello,

The VPN and the file server will be unavailable on Saturday 12 December from 22:00 to 02:00
while we apply updates. You do not need to do anything.

Status updates: https://status.sigkollect.test

SigKollect IT
"""),
    )
    m["colleague_lunch"] = email(
        sender="Femi Okoro <femi.okoro@sigkollect.test>", to=STAFF,
        subject="Re: lunch on Friday?",
        stamp="Thu, 10 Dec 2026 12:18:44 +0100", message_id="CAF3x9q2@sigkollect.test",
        sender_ip="192.0.2.30",
        extra=(("In-Reply-To", "<CAT0lu71@sigkollect.test>"), ("References", "<CAT0lu71@sigkollect.test>")),
        body=text("""
Friday works. 1pm at the usual place?

Femi

On Thu, 10 Dec 2026 at 11:52, Tolu Adeyemi wrote:
> Lunch on Friday? I want to hear how the audit went.
"""),
    )
    forwarded = email(
        sender="Swift Parcel <tracking@swiftparcel.test>", to="Femi Okoro <femi.okoro@sigkollect.test>",
        subject="Delivered: SP7729911", stamp="Tue, 08 Dec 2026 15:02:00 +0100",
        message_id="sp7729911.delivered@swiftparcel.test", sender_ip="203.0.113.40",
        body=text("Your parcel SP7729911 was delivered and signed for by RECEPTION.\n"),
    )
    m["forwarded_delivery"] = email(
        sender="Femi Okoro <femi.okoro@sigkollect.test>", to=STAFF,
        subject="Fwd: Delivered: SP7729911",
        stamp="Tue, 08 Dec 2026 15:30:12 +0100", message_id="CAF3fwd1@sigkollect.test",
        sender_ip="192.0.2.30",
        body=multipart("mixed", "fwd-mix-7729911", text("""
Tolu, your monitor arrived. Reception has it.
"""), ([
            ("Content-Type", "message/rfc822"),
            ("Content-Disposition", 'attachment; filename="Delivered SP7729911.eml"'),
        ], forwarded)),
    )
    m["school_newsletter"] = email(
        sender="Palmgrove School <office@palmgrove.test>", to=STAFF,
        subject="End of term: dates and the carol service",
        stamp="Fri, 04 Dec 2026 15:10:00 +0100", message_id="term-end-2026@palmgrove.test",
        sender_ip="198.51.100.140",
        body=text("""
Dear parents,

Term ends on Friday 18 December at 12:00. The carol service is on Thursday 17 December at
10:00 in the hall; parents are welcome.

The calendar for next term: https://palmgrove.test/calendar

Mrs Bello
School office
"""),
    )
    m["utility_bill"] = email(
        sender="Lagoon Power <bills@lagoonpower.test>", to=STAFF,
        subject="Your December bill",
        stamp="Tue, 01 Dec 2026 07:15:00 +0100", message_id="bill-122026-5531@lagoonpower.test",
        sender_ip="203.0.113.150",
        body=multipart("mixed", "lp-mix-5531", text("""
Dear customer,

Your bill for account 0045531 is attached. Amount due: NGN 21,380, by 15 December 2026.

Lagoon Power
"""), attachment("application/pdf", pdf("Lagoon Power - December bill", [
            "Account 0045531", "Units used: 312 kWh", "Amount due: NGN 21,380", "Due: 15 December 2026",
        ]), "Lagoon-Power-bill-December-2026.pdf")),
    )
    m["event_ticket"] = email(
        sender="Gidi Live <tickets@gidilive.test>", to=STAFF,
        subject="Your tickets for Lagos Jazz Night",
        stamp="Sat, 05 Dec 2026 19:45:00 +0100", message_id="tix-55120@gidilive.test",
        sender_ip="198.51.100.200",
        body=multipart("mixed", "gl-mix-55120", text("""
Your tickets are attached. Show the QR code on your phone or a printout at the door.

Lagos Jazz Night, Saturday 19 December 2026, doors 19:00.
"""), attachment("application/pdf", pdf("Gidi Live - Lagos Jazz Night", [
            "2 tickets, standing", "Order 55120", "Saturday 19 December 2026, doors 19:00",
        ]), "tickets-55120.pdf")),
    )
    m["survey_request"] = email(
        sender="Kora Market <feedback@koramarket.test>", to=STAFF,
        subject="How did we do?",
        stamp="Thu, 10 Dec 2026 10:00:00 +0100", message_id="survey-48213@koramarket.test",
        sender_ip="198.51.100.21", return_path="bounces@mail.koramarket.test",
        body=text("""
Hi Tolu,

Your order KM-48213 was delivered yesterday. Would you tell us how it went? Two questions,
under a minute:

https://www.koramarket.test/feedback/KM-48213

Kora Market
"""),
    )
    m["supplier_invoice"] = email(
        sender="Brightline Supplies <accounts@brightline.test>", to="SigKollect Finance <finance@sigkollect.test>",
        subject="Invoice BL-2026-1150",
        stamp="Mon, 30 Nov 2026 09:05:00 +0100", message_id="inv-bl-2026-1150@brightline.test",
        sender_ip="203.0.113.61",
        body=multipart("mixed", "bl-mix-1150", text("""
Good morning,

Please find invoice BL-2026-1150 attached, for the printer paper and toner delivered on
27 November. Payment terms: 30 days, to the account on the invoice as before.

Regards,
Chidi Nwosu
Brightline Supplies
"""), attachment("application/pdf", pdf("Brightline Supplies - Invoice BL-2026-1150", [
            "To: SigKollect Limited", "20 boxes A4 paper    NGN 96,000",
            "4 toner cartridges   NGN 148,000", "Total                NGN 244,000",
        ]), "Invoice-BL-2026-1150.pdf")),
    )
    m["meeting_invite"] = email(
        sender="Kemi Adebayo <kemi.adebayo@sigkollect.test>", to=STAFF,
        subject="Invitation: Q1 planning, Tue 15 Dec 10:00",
        stamp="Thu, 10 Dec 2026 08:00:00 +0100", message_id="cal-q1plan@sigkollect.test",
        sender_ip="192.0.2.30",
        body=multipart("mixed", "cal-mix-q1", multipart("alternative", "cal-alt-q1", text("""
Q1 planning
Tuesday 15 December, 10:00 to 11:00
Join the video call: https://meet.sigkollect.test/q1-planning
You can also join from the Microsoft Teams app with meeting ID 482 119 334.
"""), ([("Content-Type", 'text/calendar; charset="us-ascii"; method=REQUEST'),
                ("Content-Transfer-Encoding", "7bit")],
               ics("q1plan@sigkollect.test", "Q1 planning", "20261215T090000Z", "20261215T100000Z",
                   "kemi.adebayo@sigkollect.test", "tolu.adeyemi@sigkollect.test",
                   "https://meet.sigkollect.test/q1-planning"))),
            attachment("application/ics", ics(
                "q1plan@sigkollect.test", "Q1 planning", "20261215T090000Z", "20261215T100000Z",
                "kemi.adebayo@sigkollect.test", "tolu.adeyemi@sigkollect.test",
                "https://meet.sigkollect.test/q1-planning"), "invite.ics")),
    )
    m["meeting_minutes"] = email(
        sender="Femi Okoro <femi.okoro@sigkollect.test>", to="Risk committee <risk@sigkollect.test>",
        subject="Minutes: risk committee, 10 December",
        stamp="Thu, 10 Dec 2026 17:20:00 +0100", message_id="CAF3min9@sigkollect.test",
        sender_ip="192.0.2.30",
        body=multipart("mixed", "min-mix-1210", text("""
All,

Minutes from today attached. Two actions: Tolu to circulate the updated risk register by
17 December; me to book the January session.

Femi
"""), attachment("application/pdf", pdf("Risk committee minutes, 10 December 2026", [
            "Present: K. Adebayo, F. Okoro, T. Adeyemi", "Action 1: updated risk register, 17 December",
            "Action 2: book the January session",
        ]), "minutes.2026-12-10.final.pdf")),
    )
    m["family_photos_zip"] = email(
        sender="Tunde Adeyemi <tunde.adeyemi@example.net>", to=STAFF,
        subject="Photos from Sunday",
        stamp="Mon, 07 Dec 2026 20:11:37 +0100", message_id="CAJt2photos@example.net",
        sender_ip="198.51.100.230",
        body=multipart("mixed", "tu-mix-photos", text("""
Here are the photos from Sunday. Mum wants copies of the second one.

Tunde
"""), attachment("application/zip", zip_stored([
            ("sunday/IMG_2041.png", png(4, 3, (200, 120, 60))),
            ("sunday/IMG_2042.png", png(4, 3, (60, 120, 200))),
        ]), "sunday-photos.zip")),
    )
    return m


def hard_cases() -> dict[str, bytes]:
    """Ten legitimate emails that look like phishing to at least one rule, as real mail does."""
    m = {}
    m["helpdesk_reply_to"] = email(
        sender="Reelbox Support <support@reelbox.test>", to=STAFF,
        subject="[Ticket 88213] Your refund request",
        stamp="Fri, 04 Dec 2026 13:40:00 +0100", message_id="ticket-88213-3@reelbox.test",
        sender_ip="203.0.113.88",
        # Help desk software takes replies on its own domain and threads them into the ticket.
        extra=(("Reply-To", "Reelbox Support <support+t88213@reelbox.helpdesk.example.net>"),),
        body=text("""
Hi Tolu,

We have refunded NGN 4,400 to the card ending 4417. It can take up to five working days to
show on your statement.

Reply to this email if anything else comes up; it goes straight to ticket 88213.

Amaka, Reelbox Support
"""),
    )
    m["mailing_list_reply_to"] = email(
        sender="Ngozi Eze <ngozi.eze@example.org>", to="AppSec Lagos <appsec-lagos@lists.example.net>",
        subject="[appsec-lagos] December meetup: slides and recording",
        stamp="Thu, 10 Dec 2026 21:05:00 +0100", message_id="CAN9meetup@example.org",
        sender_ip="198.51.100.180", relay="lists.example.net",
        return_path="appsec-lagos-bounces@lists.example.net",
        extra=(
            ("Reply-To", "AppSec Lagos <appsec-lagos@lists.example.net>"),
            ("List-Id", "AppSec Lagos <appsec-lagos.lists.example.net>"),
            ("List-Unsubscribe", "<https://lists.example.net/unsubscribe/appsec-lagos>"),
            ("Precedence", "list"),
        ),
        body=text("""
Thanks to everyone who came on Tuesday. The slides and the recording are on the group page:
https://lists.example.net/appsec-lagos/2026-12

Next meetup: 14 January. Talk proposals welcome.

Ngozi
"""),
    )
    m["bulk_sender_return_path"] = email(
        sender="The Ledger Weekly <newsletter@ledgerweekly.test>", to=STAFF,
        subject="The Ledger Weekly: year in review",
        stamp="Thu, 10 Dec 2026 06:00:00 +0100", message_id="lw-2026-50@ledgerweekly.test",
        sender_ip="198.51.100.99", relay="out.sendwave.example.com",
        # The bulk sender's bounce address, which tracks undelivered mail for the sender.
        return_path="bounce-4471-50@mail.sendwave.example.com",
        extra=(("List-Unsubscribe", "<https://ledgerweekly.test/unsubscribe?u=4471>"),),
        body=text("""
THE LEDGER WEEKLY: 2026 IN REVIEW

The ten stories our readers read most this year:
https://ledgerweekly.test/2026/12/year-in-review

Unsubscribe: https://ledgerweekly.test/unsubscribe?u=4471
"""),
    )
    m["click_tracking_links"] = email(
        # Under example.org, not .test: link text counts as a domain only when it ends in a
        # public suffix, and .test is not on the list.
        sender="Okra Home <deals@shop.example.org>", to=STAFF,
        subject="Up to 40% off home office, this weekend only",
        stamp="Fri, 11 Dec 2026 07:00:00 +0100", message_id="deals-1211@shop.example.org",
        sender_ip="198.51.100.99", relay="out.sendwave.example.com",
        return_path="bounce-oh-1211@mail.sendwave.example.com",
        extra=(("List-Unsubscribe", "<https://click.sendwave.example.com/unsub/oh-1211>"),),
        # The bulk sender rewrites every link to count clicks; the text keeps the shop's address.
        body=multipart("alternative", "oh-alt-1211", text("""
Up to 40% off home office this weekend: shop.example.org/sale
Unsubscribe: https://click.sendwave.example.com/unsub/oh-1211
"""), text("""
<html><body>
<h2>Up to 40% off home office, this weekend only</h2>
<p>Desks, chairs and lamps: <a href="https://click.sendwave.example.com/l/oh-1211/a81f">shop.example.org/sale</a></p>
<p style="font-size:11px"><a href="https://click.sendwave.example.com/unsub/oh-1211">Unsubscribe</a></p>
</body></html>
""", "html")),
    )
    m["docs_comment_notification"] = email(
        # Shared-document services put the commenter's address in the display name.
        sender='"kemi.adebayo@sigkollect.test (Example Docs)" <comments-noreply@docs.example.com>',
        to=STAFF, subject="Kemi Adebayo commented on Risk register 2027",
        stamp="Wed, 09 Dec 2026 11:47:00 +0100", message_id="comment-5f2a@docs.example.com",
        sender_ip="203.0.113.7",
        body=text("""
Kemi Adebayo commented on Risk register 2027:

"Can we split R-07 into the supplier part and the cloud part?"

Open the document: https://docs.example.com/d/rr2027#comment-5f2a
"""),
    )
    m["internationalised_sender"] = email(
        # A shop on an internationalised domain name: buecherhaus with a u-umlaut, in punycode.
        sender=f"Bucherhaus <news@{'bücherhaus.test'.encode('idna').decode()}>", to=STAFF,
        subject="New this week: books for the holidays",
        stamp="Wed, 09 Dec 2026 09:00:00 +0100", message_id="news-50@xn--bcherhaus-q9a.test",
        sender_ip="203.0.113.170",
        body=text("""
New this week: twelve books for the holidays, and free delivery in Lagos until 20 December.

https://xn--bcherhaus-q9a.test/holidays
"""),
    )
    m["locked_bank_statement"] = email(
        sender="Harbour Bank <estatements@harbourbank.test>", to=STAFF,
        subject="Your November e-statement",
        stamp="Tue, 01 Dec 2026 08:05:00 +0100", message_id="estmt-2026-11@harbourbank.test",
        sender_ip="198.51.100.5",
        body=multipart("mixed", "hb-mix-estmt", text("""
Dear Tolu Adeyemi,

Your November 2026 statement is attached. To open it, enter your date of birth as DDMMYYYY.

Harbour Bank
"""), attachment("application/pdf", locked_pdf(pdf("Harbour Bank statement, November 2026", [
            "Account ending 3381", "Opening balance NGN 412,050.00", "Closing balance NGN 398,775.40",
        ]), "14031990"), "Statement-Nov-2026.pdf")),
    )
    m["encrypted_payslip_zip"] = email(
        sender="Northwind Payroll <payslips@northwind.test>", to=STAFF,
        subject="Your payslip for November 2026",
        stamp="Fri, 27 Nov 2026 16:00:00 +0100", message_id="payslip-2026-11-0117@northwind.test",
        sender_ip="203.0.113.120",
        body=multipart("mixed", "nw-mix-0117", text("""
Hello Tolu,

Your November payslip is attached in an encrypted ZIP. The password is the one we sent to
your phone when you joined; it has not changed.

Northwind Payroll, for SigKollect Limited
"""), attachment("application/zip", zip_stored(
            [("payslip-2026-11.pdf", pdf("Payslip, November 2026", ["Employee 0117", "Net pay: see attached"]))],
            password=b"nw-0117-pay",
        ), "payslip-2026-11.zip")),
    )
    m["e_invoice_embedded_xml"] = email(
        sender="Brightline Supplies <accounts@brightline.test>", to="SigKollect Finance <finance@sigkollect.test>",
        subject="Invoice BL-2026-1187 (e-invoice)",
        stamp="Thu, 10 Dec 2026 09:10:00 +0100", message_id="inv-bl-2026-1187@brightline.test",
        sender_ip="203.0.113.61",
        body=multipart("mixed", "bl-mix-1187", text("""
Good morning,

Invoice BL-2026-1187 is attached. From this month our invoices are e-invoices: the PDF carries
the invoice data as an XML file inside it (Factur-X), so your accounts software can read it.

Regards,
Chidi Nwosu
Brightline Supplies
"""), attachment("application/pdf", pdf("Brightline Supplies - Invoice BL-2026-1187", [
            "To: SigKollect Limited", "10 boxes A4 paper    NGN 48,000", "Total                NGN 48,000",
        ], embedded=("factur-x.xml", FACTURX)), "Invoice-BL-2026-1187.pdf")),
    )
    m["e_signature_request"] = email(
        # Signing services send from their own domain and take replies at the sender's address.
        sender="Chidi Nwosu via SignFlow <notifications@signflow.example.com>",
        to="SigKollect Finance <finance@sigkollect.test>",
        subject="Chidi Nwosu sent you a document to sign: Supply agreement 2027",
        stamp="Thu, 10 Dec 2026 15:30:00 +0100", message_id="env-7781-sign@signflow.example.com",
        sender_ip="203.0.113.9",
        extra=(("Reply-To", "Chidi Nwosu <chidi.nwosu@brightline.test>"),),
        body=text("""
Chidi Nwosu (Brightline Supplies) sent you a document to review and sign:
Supply agreement 2027

Review the document: https://app.signflow.example.com/sign/env-7781

Questions about the document? Reply to this email to reach Chidi.
"""),
    )
    return m


def build() -> dict[str, bytes]:
    emails = {**everyday(), **hard_cases()}
    assert len(emails) == 30
    return {f"{name}.eml": raw for name, raw in emails.items()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "corpus" / "benign")
    out = parser.parse_args().out
    out.mkdir(parents=True, exist_ok=True)
    for name, raw in build().items():
        (out / name).write_bytes(raw)
    print(f"wrote {len(build())} emails to {out}")


if __name__ == "__main__":
    main()
