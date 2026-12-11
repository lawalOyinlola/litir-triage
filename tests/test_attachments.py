import hashlib
import io
import json
import sys
import time
import zipfile
from email import policy
from email.message import EmailMessage
from importlib.resources import files
from pathlib import Path

import pytest
import yara_x

from litir import attachments
from litir.attachments import (
    MAX_ENTRIES,
    attachment_findings,
    check,
    has_macros,
    load_yara,
    name_facts,
    pdf_text,
    real_kind,
    shown_name,
    yara_hits,
)
from litir.parse import parse
from litir.pdf_worker import MAX_PDF_PAGES, PARTIAL
from litir.verdict import _check_defanged

ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC = ROOT / "corpus" / "synthetic"
YARA = load_yara(ROOT / "rules" / "yara")
# A PE header and nothing else: "MZ", then e_lfanew pointing to "PE\0\0". It cannot run.
PE = bytearray(512)
PE[0:2], PE[0x3C:0x40], PE[0x80:0x84] = b"MZ", (0x80).to_bytes(4, "little"), b"PE\0\0"
PE = bytes(PE)
# The smallest set of names that makes a ZIP an Office Open XML package.
OOXML = ["[Content_Types].xml", "_rels/.rels", "word/document.xml"]


def payload_of(path: str) -> bytes:
    return parse((SYNTHETIC / path).read_bytes()).attachments[0].payload


def with_root_class(ole: bytes, clsid: str) -> bytes:
    """An OLE file with its root storage's class changed, such as to a Windows Installer's."""
    data = bytearray(ole)
    directory = (int.from_bytes(data[48:52], "little") + 1) * 512  # 512-byte sectors (v3)
    a, b, c, d, e = clsid.split("-")
    data[directory + 80 : directory + 96] = (
        bytes.fromhex(a)[::-1] + bytes.fromhex(b)[::-1] + bytes.fromhex(c)[::-1]
        + bytes.fromhex(d) + bytes.fromhex(e)
    )
    return bytes(data)


def email_with(*parts: tuple[str, str, bytes]) -> bytes:
    """An email with each (file name, content type, bytes) attached. Reserved names (D-135)."""
    message = EmailMessage(policy=policy.SMTP)
    message["From"] = "<office@example.com>"
    message["Subject"] = "t"
    message.set_content("attached\n")
    for name, ctype, data in parts:
        main, sub = ctype.split("/")
        message.add_attachment(data, maintype=main, subtype=sub, filename=name)
    return message.as_bytes()


def zip_of(names: list[str], encrypted: bool = False) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(zipfile.ZipInfo(name, date_time=(2026, 12, 10, 0, 0, 0)), b"x")
    data = bytearray(buffer.getvalue())
    if encrypted:  # zipfile clears the bit when it writes, so set it in both headers
        data[data.index(b"PK\x03\x04") + 6] |= 1
        data[data.index(b"PK\x01\x02") + 8] |= 1
    return bytes(data)


def pdf_pages(texts: list[str]) -> bytes:
    """A small valid PDF with one line of text on each page."""
    count = len(texts)
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>"]
    kids = " ".join(f"{3 + 2 * i} 0 R" for i in range(count))
    objs.append(f"<< /Type /Pages /Kids [{kids}] /Count {count} >>".encode())
    font = 3 + 2 * count
    for i, text in enumerate(texts):
        stream = f"BT /F1 12 Tf 72 712 Td ({text}) Tj ET".encode()
        objs.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {4 + 2 * i} 0 R "
            f"/Resources << /Font << /F1 {font} 0 R >> >> >>".encode()
        )
        objs.append(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    out, offsets = bytearray(b"%PDF-1.4\n"), []
    for number, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


# --- Vendored lists --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name, sha256, entries",
    [
        ("file_extensions_executables.txt", "795cabdb0a2b3f4d385ae5d18323323f1648118c1fa716763b44d561928b46b6", 41),
        ("file_extensions_macros.txt", "7415980899b3d9d9811622c05ad4b9cff06ddc49878ab5408b4df5a203aea1ab", 22),
        ("file_extensions_common_archives.txt", "b1159d53f5cebdf0e328ff80973d6090325bae1fa046dd3c3f74a7b55d11d126", 10),
    ],
)
def test_the_vendored_extension_lists_are_the_pinned_ones(name, sha256, entries):
    assert hashlib.sha256(files("litir.data").joinpath(name).read_bytes()).hexdigest() == sha256
    assert len(attachments._extensions(name)) == entries


# --- Names -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name, executable, double, rtlo",
    [
        ("invoice.pdf.exe", True, True, False),
        ("invoice.pdf.exe . ", True, True, False),  # Windows drops the trailing dot and spaces
        ("invoice.pdf          .exe", True, True, False),  # padding pushes ".exe" out of view
        ("setup.exe", True, False, False),
        ("photo.jpeg.scr", True, True, False),
        ("archive.tar.gz", False, False, False),
        ("report.v2.pdf", False, False, False),
        ("invoice\u202efdp.exe", True, False, True),  # shows as "invoiceexe.pdf"
        ("notes\u2066.txt", False, False, True),
        ("file.ex\u200ee", True, False, True),  # an invisible mark inside the extension
        ("setup.exe.exe", True, False, False),  # nothing harmless-looking in front
        (None, False, False, False),
    ],
)
def test_name_facts(name, executable, double, rtlo):
    facts = name_facts(name)
    assert (facts.executable, facts.double_extension, facts.rtlo) == (executable, double, rtlo)


def test_a_name_is_shown_with_its_direction_controls_written_out_and_defanged():
    assert shown_name("invoice\u202efdp.exe") == "invoice<U+202E>fdp[.]exe"
    _check_defanged(shown_name("pay at example.com\u202e.exe"))


# --- Real type -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data, kind",
    [
        (PE, "executable"),
        (zip_of(["a.txt"]), "archive"),
        (zip_of(OOXML), "office"),
        (zip_of(["[Content_Types].xml", "scan.exe"]), "archive"),  # only one Office file name
        (zip_of(["[Content_Types].xml", "_rels/.rels", "scan.exe"]), "archive"),  # no main part
        (zip_of(["META-INF/MANIFEST.MF", "a.class"]), "executable"),  # a Java archive
        (bytes.fromhex("d0cf11e0a1b11ae1") + bytes(504), "office"),
        (pdf_pages(["hello"]), "pdf"),
        (b"<!doctype html><html><body>hi</body></html>", "html"),
        (b"just some words", None),
    ],
)
def test_real_kind_comes_from_the_bytes(data, kind):
    assert real_kind(data)[0] == kind


MSI = "000C1084-0000-0000-C000-000000000046"


def test_an_installer_is_an_executable_whatever_its_name_and_type_claim():
    ppt = payload_of("attachment_vba_macro.eml")
    assert real_kind(ppt)[0] == "office"
    msi = with_root_class(ppt, MSI)
    assert real_kind(msi) == ("executable", "executable (.msi)")
    email = parse(email_with(("deck.ppt", "application/vnd.ms-powerpoint", msi)))
    facts = check(email)
    assert facts["executable"] and facts["type_mismatch"]


def test_an_installer_is_known_by_its_stream_names_too():
    ppt = payload_of("attachment_vba_macro.eml")
    name = "PowerPoint Document".encode("utf-16-le")
    at = ppt.rindex(name)  # the directory entry; the same text comes earlier in a stream
    renamed = ppt[:at] + "\u4840".encode("utf-16-le") + ppt[at + 2 :]  # an encoded name
    assert real_kind(renamed)[0] == "executable"


def test_an_ole_file_is_labelled_by_its_format():
    assert real_kind(bytes.fromhex("d0cf11e0a1b11ae1") + bytes(504)) == (
        "office",
        "office (OLE compound file)",
    )


def test_a_program_counts_as_executable_by_its_bytes_whatever_its_name():
    email = parse(email_with(("report.pdf", "application/pdf", PE)))
    assert check(email)["executable"] is True


def test_type_mismatch_compares_the_bytes_with_the_name_and_the_declared_type():
    facts = attachment_findings(parse(email_with(
        ("invoice.pdf", "application/pdf", PE),  # both claims are wrong
        ("invoice.exe", "application/pdf", PE),  # the declared type is wrong
        ("report.pdf", "application/pdf", pdf_pages(["ok"])),
        ("report.pdf", "application/octet-stream", pdf_pages(["ok"])),  # no claim from the type
    )))
    assert [f.type_mismatch for f in facts] == [True, True, False, False]


# --- Content ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path, macros",
    [
        ("attachment_vba_macro.eml", True),  # VBA in a PowerPoint 97-2003 file (oletools sample)
        ("attachment_xlm_macro.eml", True),  # an Excel 4 macro sheet in an .xlsm (oletools sample)
        ("attachment_clean_pdf.eml", False),
    ],
)
def test_macros(path, macros):
    [finding] = attachment_findings(parse((SYNTHETIC / path).read_bytes()))
    assert finding.macros is macros


def test_bytes_that_are_not_office_have_no_macros():
    assert has_macros(b"\xd0\xcf\x11\xe0 not really OLE") is False
    assert has_macros(zip_of(["a.txt"])) is False


def test_an_office_zip_past_the_unpack_limits_is_not_given_to_olevba(monkeypatch):
    # 30 KB that unpacks to 30 MB: an OLE header and zeros in word/vbaProject.bin.
    [finding] = attachment_findings(parse((SYNTHETIC / "attachment_zip_bomb.eml").read_bytes()))
    assert finding.real_type == "office (Office Open XML)"
    assert finding.scan_incomplete and not finding.macros

    def refuse(*args, **kwargs):
        raise AssertionError("olevba was run")

    monkeypatch.setattr(attachments, "VBA_Parser", refuse)
    assert has_macros(payload_of("attachment_zip_bomb.eml")) is None


@pytest.mark.parametrize(
    "limit, value",
    [("MAX_MEMBER_BYTES", 0), ("MAX_UNPACKED_BYTES", 2), ("MAX_ZIP_ENTRIES", 2)],
)
def test_each_unpack_limit_holds_on_its_own(monkeypatch, limit, value):
    data = zip_of(OOXML)  # three entries of one byte each
    assert has_macros(data) is False
    monkeypatch.setattr(attachments, limit, value)
    assert has_macros(data) is None


@pytest.mark.parametrize(
    "data, rule",
    [
        (b'<html><form><input name="p" type="password"></form></html>', "html_credential_form"),
        (
            (
                b"<script>var b = new Blob([Uint8Array.from(atob(d))]);"
                b'a.href = URL.createObjectURL(b); a.download = "x";</script>'
            ),
            "html_smuggling",
        ),
        (b"%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript /JS (x) >> >>", "pdf_active_content"),
        (b"%PDF-1.7\n1 0 obj << /S /Launch /F (cmd) >>", "pdf_active_content"),
        (b'eval(unescape("%61"))', "script_obfuscation"),
    ],
)
def test_each_yara_rule_fires_on_its_sample(data, rule):
    assert rule in yara_hits(data, YARA)


@pytest.mark.parametrize(
    "data",
    [
        b"<html><form><input name=q></form></html>",  # a form without a password
        b"<script>new Blob([x])</script>",  # a blob that is never saved
        pdf_pages(["plain"]),
        b"eval(total)",
    ],
)
def test_yara_rules_stay_quiet_on_ordinary_content(data):
    assert yara_hits(data, YARA) == ()


def test_yara_rules_cannot_include_other_files(tmp_path):
    other = tmp_path / "elsewhere" / "b.yar"
    other.parent.mkdir()
    other.write_text("rule b { condition: true }\n")  # valid, so only the include is refused
    (tmp_path / "a.yar").write_text(f'include "{other}"\nrule a {{ condition: true }}\n')
    with pytest.raises(yara_x.CompileError, match="include statements not allowed"):
        load_yara(tmp_path)


def test_no_rules_means_no_scan():
    assert yara_hits(b"anything", None) == ()


def test_a_yara_timeout_is_an_incomplete_scan_not_a_match(monkeypatch):
    class SlowScanner:
        def __init__(self, rules):
            pass

        def set_timeout(self, seconds):
            pass

        def scan(self, data):
            raise yara_x.TimeoutError("timed out")

    monkeypatch.setattr(attachments.yara_x, "Scanner", SlowScanner)
    assert yara_hits(b"anything", YARA) is None
    email = parse(email_with(("notes.txt", "text/plain", b"hello")))
    facts = check(email, YARA)
    assert facts["yara_match"] is False and facts["scan_incomplete"] is True
    [finding] = attachment_findings(email, YARA)
    assert finding.yara_hits == () and finding.scan_incomplete


def test_pdf_text_is_read_up_to_the_page_limit():
    assert pdf_text(pdf_pages(["Quarterly report"])) == ("Quarterly report", True)
    text, read = pdf_text(pdf_pages([f"page{n:02d}" for n in range(MAX_PDF_PAGES + 5)]))
    assert text.split("\n") == [f"page{n:02d}" for n in range(MAX_PDF_PAGES)] and read


def test_a_pdf_with_no_text_is_read_in_full():
    assert pdf_text(pdf_pages([""])) == ("", True)
    email = parse(email_with(("scan.pdf", "application/pdf", pdf_pages([""]))))
    assert check(email)["scan_incomplete"] is False


def test_a_pdf_pypdf_cannot_read_is_incomplete():
    assert pdf_text(b"%PDF-1.7\n garbage") == ("", False)
    email = parse(email_with(("report.pdf", "application/pdf", b"%PDF-1.7\n garbage")))
    assert check(email)["scan_incomplete"] is True


def encrypted(pdf: bytes, user_password: str) -> bytes:
    from pypdf import PdfReader, PdfWriter

    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf)))
    writer.encrypt(user_password=user_password, owner_password="owner", algorithm="RC4-128")
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def test_a_pdf_that_opens_without_a_password_is_read():
    assert pdf_text(encrypted(pdf_pages(["statement"]), "")) == ("statement", True)


def test_a_pdf_behind_a_password_is_incomplete():
    assert pdf_text(encrypted(pdf_pages(["statement"]), "1234")) == ("", False)


def test_the_pages_read_before_pypdf_fails_are_kept(monkeypatch):
    partial = f"import sys; sys.stdout.write('first page'); sys.exit({PARTIAL})"
    monkeypatch.setattr(attachments, "_PDF_WORKER", [sys.executable, "-c", partial])
    assert pdf_text(pdf_pages(["x"])) == ("first page", False)
    [finding] = attachment_findings(parse(email_with(("a.pdf", "application/pdf", pdf_pages(["x"])))))
    assert finding.extracted_text_chars == len("first page") and finding.scan_incomplete


def test_a_pdf_past_the_deadline_is_stopped_and_reported(monkeypatch):
    # A child that never finishes stands in for a page that keeps pypdf busy.
    monkeypatch.setattr(attachments, "_PDF_WORKER", [sys.executable, "-c", "while True: pass"])
    monkeypatch.setattr(attachments, "PDF_BUDGET", 0.5)
    started = time.monotonic()
    assert pdf_text(pdf_pages(["slow"])) == ("", False)
    assert time.monotonic() - started < 3
    email = parse(email_with(("report.pdf", "application/pdf", pdf_pages(["slow"]))))
    assert check(email)["scan_incomplete"] is True


def test_a_pdf_worker_that_fails_gives_no_text_and_is_incomplete(monkeypatch):
    crash = "import sys; sys.stdout.write('half a page'); sys.exit(3)"  # output cut short
    monkeypatch.setattr(attachments, "_PDF_WORKER", [sys.executable, "-c", crash])
    assert pdf_text(pdf_pages(["x"])) == ("", False)
    email = parse(email_with(("report.pdf", "application/pdf", pdf_pages(["x"]))))
    assert check(email)["scan_incomplete"] is True


def test_a_pdf_worker_that_cannot_start_is_incomplete(monkeypatch):
    monkeypatch.setattr(attachments, "_PDF_WORKER", ["/nonexistent/litir-python"])
    assert pdf_text(pdf_pages(["x"])) == ("", False)


# --- Archives --------------------------------------------------------------------------------


def test_names_inside_a_zip_are_listed_checked_and_capped():
    names = [f"file{n}.txt" for n in range(MAX_ENTRIES + 10)] + ["scan.pdf.exe"]
    email = parse(email_with(("files.zip", "application/zip", zip_of(names, encrypted=True))))
    [finding] = attachment_findings(email)
    assert len(finding.archive_entries) == MAX_ENTRIES
    assert finding.archive_entries[0] == "file0[.]txt"
    assert finding.encrypted_archive
    facts = check(email)
    assert facts["executable"] and facts["double_extension"] and facts["encrypted_archive"]


def test_an_office_file_is_not_listed_as_an_archive():
    data = zip_of(OOXML)
    [finding] = attachment_findings(parse(email_with(("a.docx", "application/zip", data))))
    assert finding.archive_entries == () and not finding.encrypted_archive


def test_a_zip_dressed_as_office_is_checked_as_an_archive():
    data = zip_of(["[Content_Types].xml", "word/document.xml", "scan.pdf.exe"], encrypted=True)
    email = parse(email_with(("contract.docx", "application/msword", data)))
    [finding] = attachment_findings(email)
    assert finding.real_type == "archive (.zip)" and finding.type_mismatch
    assert "scan[.]pdf[.]exe" in finding.archive_entries
    facts = check(email)
    assert facts["executable"] and facts["double_extension"] and facts["encrypted_archive"]


def test_a_zip_past_the_entry_cap_is_an_incomplete_scan(monkeypatch):
    monkeypatch.setattr(attachments, "MAX_ZIP_ENTRIES", 3)
    capped = parse(email_with(("files.zip", "application/zip", zip_of(["a", "b", "c", "d"]))))
    assert check(capped)["scan_incomplete"] is True
    whole = parse(email_with(("files.zip", "application/zip", zip_of(["a", "b", "c"]))))
    assert check(whole)["scan_incomplete"] is False


def test_a_direction_control_in_a_folder_name_inside_a_zip_counts():
    data = zip_of(["dir\u202e/safe.txt"])
    email = parse(email_with(("files.zip", "application/zip", data)))
    assert check(email)["rtlo_filename"] is True
    [finding] = attachment_findings(email)
    assert finding.archive_entries == ("dir<U+202E>/safe[.]txt",)


# --- Signals and output ----------------------------------------------------------------------


def test_no_attachment_gives_no_facts():
    raw = b"From: <a@example.com>\r\nSubject: t\r\n\r\nhi\r\n"
    assert set(check(parse(raw)).values()) == {None}


def test_every_attachment_finding_in_the_corpus_is_defanged():
    for path in sorted((ROOT / "corpus").glob("**/*.eml")):
        output = [f.model_dump(mode="json") for f in attachment_findings(parse(path.read_bytes()), YARA)]
        for finding in output:
            for value in [finding["filename"], finding["declared_type"], *finding["archive_entries"]]:
                if value:
                    _check_defanged(value)
        assert "://" not in json.dumps(output), path.name
