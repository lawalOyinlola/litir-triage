"""The benign set (task 12, D-148): rebuilt from its script, legitimate in every name, and each hard
case as real as it claims to be."""

import io
import re
import subprocess
import sys
import zipfile
from decimal import Decimal
from email.utils import getaddresses
from pathlib import Path

import pypdf
import yaml

from litir import urls
from litir.parse import parse

ROOT = Path(__file__).resolve().parent.parent
BENIGN = ROOT / "corpus" / "benign"
RESERVED = ("example.com", "example.net", "example.org")  # RFC 2606; and .test, RFC 6761


def benign() -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in sorted(BENIGN.glob("*.eml"))}


def attachment(name: str, filename: str) -> bytes:
    email = parse(benign()[name])
    [found] = [a for a in email.attachments if a.filename == filename]
    return found.payload


def reserved(host: str) -> bool:
    host = host.lower().rstrip(".")
    return host.endswith(".test") or any(host == d or host.endswith("." + d) for d in RESERVED)


def test_the_committed_set_is_what_the_script_writes(tmp_path):
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "make_benign.py"), "--out", str(tmp_path)],
        check=True, capture_output=True,
    )
    rebuilt = {p.name: p.read_bytes() for p in sorted(tmp_path.glob("*.eml"))}
    assert len(rebuilt) == 30
    assert rebuilt == benign()  # a hand edit, or output that changes between runs, fails here


def test_every_email_parses_in_full():
    for name, raw in benign().items():
        email = parse(raw)
        assert email.parsed and not email.defects, name


def test_every_address_host_and_link_uses_a_reserved_name():
    for name, raw in benign().items():
        email = parse(raw)
        for header, value in email.headers:  # addresses, Received hosts, Message-IDs
            for host in re.findall(r"(?<![\w.-])[a-z0-9-]+(?:\.[a-z0-9-]+)+(?![\w.-]*@)", value.lower()):
                if not re.fullmatch(r"[\d.]+", host):  # an IP address: checked below
                    assert reserved(host), (name, header, host)
            for ip in re.findall(r"\[(\d+\.\d+\.\d+\.\d+)\]", value):
                assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "127.")), (name, ip)
        for header in ("From", "To", "Reply-To", "Return-Path"):
            for _, address in getaddresses(email.header(header)):
                assert reserved(address.rsplit("@", 1)[1]), (name, header)
        for link in urls._findings(email)[0]:
            assert reserved(urls.host_of(link.url)), (name, link.url)


def test_the_locked_statement_opens_only_with_its_password():
    reader = pypdf.PdfReader(io.BytesIO(attachment("locked_bank_statement.eml", "Statement-Nov-2026.pdf")))
    assert reader.is_encrypted
    assert not reader.decrypt("")  # the empty password the PDF check tries
    assert reader.decrypt("14031990")
    assert "Closing balance" in reader.pages[0].extract_text()


def test_the_payslip_zip_is_really_encrypted():
    archive = zipfile.ZipFile(io.BytesIO(attachment("encrypted_payslip_zip.eml", "payslip-2026-11.zip")))
    [entry] = archive.infolist()
    assert entry.flag_bits & 1
    payslip = archive.read(entry, pwd=b"nw-0117-pay")  # the CRC check proves the decryption
    assert payslip.startswith(b"%PDF-")


def test_the_e_invoice_carries_its_xml():
    reader = pypdf.PdfReader(io.BytesIO(attachment("e_invoice_embedded_xml.eml", "Invoice-BL-2026-1187.pdf")))
    xml = reader.attachments["factur-x.xml"][0]
    assert b"CrossIndustryInvoice" in xml
    # The same invoice as the PDF's text: its number, buyer and total.
    text = reader.pages[0].extract_text()
    assert b"<ram:ID>BL-2026-1187<" in xml and "BL-2026-1187" in text
    assert b"<ram:Name>SigKollect Limited<" in xml and "SigKollect Limited" in text
    # The total from the PDF's Total line, not "NGN 48,000" anywhere: the line item says it too.
    [pdf_total] = re.findall(r"^Total\s+NGN\s+([\d,]+)\s*$", text, re.MULTILINE)
    [xml_total] = re.findall(rb"<ram:GrandTotalAmount>([\d.]+)</ram:GrandTotalAmount>", xml)
    assert Decimal(pdf_total.replace(",", "")) == Decimal(xml_total.decode()) == Decimal(48000)


def test_the_clean_tier_is_the_benign_set():
    tiers = yaml.safe_load((ROOT / "corpus" / "tiers.yml").read_text())
    assert tiers["clean"] == ["benign"]
