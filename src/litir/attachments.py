"""Attachments: what each file really is, what its name claims, and what it carries (task 9, D-143).

Nothing here opens, renders or runs an attachment, and nothing is written to disk. Every check
reads the bytes in memory:

- Real type: from the bytes. puremagic reads the magic numbers; a ZIP is then opened as an archive
  (central directory only, nothing unpacked) to tell an Office document from a plain archive, and
  an OLE file's directory tells an Office document from an MSI installer.
- Name: an executable extension, a double extension ("invoice.pdf.exe") and a right-to-left
  override, which makes "invoice<U+202E>fdp.exe" show as "invoiceexe.pdf". The extension lists are
  Sublime Security's (MIT), vendored in `data/` with their hashes.
- Type mismatch: the name or the declared type claims one kind of file and the bytes are another.
- Macros: VBA through oletools' olevba, and Excel 4 (XLM) macro sheets. Encrypted documents are
  not decrypted. olevba unpacks ZIP entries in memory, so an Office ZIP that would unpack past
  the size limits is not given to it.
- YARA: the rules in `rules/yara/`, through YARA-X, with a time limit per file.
- PDF text: pypdf, in a child process (`pdf_worker.py`) that is killed at the deadline. Only the
  character count reaches the verdict.
- Scan incomplete: a check that could not finish (YARA or PDF past the deadline, a PDF pypdf
  cannot read or that needs a password, an Office ZIP past the size limits, a ZIP past the entry
  cap) is reported as such, not as a result.
- ZIP: the names inside, one level deep, checked like attachment names; an encrypted entry is
  noted.

Every name that reaches the verdict is defanged, with direction controls shown as "<U+202E>".
"""

import hashlib
import io
import logging
import subprocess
import sys
import zipfile
from dataclasses import dataclass, replace
from functools import cache
from importlib.resources import files
from pathlib import Path

import olefile
import puremagic
import yara_x
from oletools.olevba import TYPE_TEXT, VBA_Parser

from litir.defang import defang
from litir.intel import Intel
from litir.parse import Attachment, ParsedEmail
from litir.pdf_worker import PARTIAL
from litir.verdict import AttachmentFinding

MAX_ENTRIES = 50  # archive names kept in the verdict; all of them are checked
MAX_ZIP_ENTRIES = 10_000  # an archive with more is read no further
# What an Office ZIP may unpack to before olevba reads it. zipfile stops each read at the size the
# central directory gives, so these limits hold for olevba's reads as well.
MAX_MEMBER_BYTES = 25_000_000
MAX_UNPACKED_BYTES = 100_000_000
PDF_BUDGET = 5.0  # seconds per PDF, the child process's start included
_PDF_WORKER = [sys.executable, "-I", "-m", "litir.pdf_worker"]
YARA_TIMEOUT = 5  # seconds per file
# Characters that change the direction of the text around them (Unicode bidi controls).
BIDI = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
# Kinds of file, so a name, a declared type and the bytes can be compared.
EXECUTABLE, OFFICE, PDF, ARCHIVE, HTML, IMAGE = (
    "executable", "office", "pdf", "archive", "html", "image"
)
_OTHER_KINDS = {
    "pdf": PDF,
    "html": HTML, "htm": HTML, "xhtml": HTML, "shtml": HTML,
    "png": IMAGE, "jpg": IMAGE, "jpeg": IMAGE, "gif": IMAGE, "bmp": IMAGE, "webp": IMAGE,
    "rtf": OFFICE, "ole": OFFICE, "wb3": OFFICE,
    "elf": EXECUTABLE, "msi": EXECUTABLE,
}
_OLE = bytes.fromhex("d0cf11e0a1b11ae1")  # Office 97-2003, and MSI installers
# The root storage's class of a Windows Installer package, patch and transform.
_MSI_CLASSES = {
    "000C1084-0000-0000-C000-000000000046",
    "000C1086-0000-0000-C000-000000000046",
    "000C1082-0000-0000-C000-000000000046",
}
# The parts of an Office Open XML package that hold its main document.
_OOXML_PARTS = ("word/", "xl/", "ppt/", "visio/")
_DECLARED_KINDS = {
    "application/pdf": PDF,
    "text/html": HTML,
    "application/zip": ARCHIVE,
    "application/x-zip-compressed": ARCHIVE,
    "application/x-rar-compressed": ARCHIVE,
    "application/x-7z-compressed": ARCHIVE,
    "application/x-msdownload": EXECUTABLE,
    "application/x-dosexec": EXECUTABLE,
    "application/msword": OFFICE,
    "application/rtf": OFFICE,
}

# Their own complaints about a malformed file are not the analysis, and would fill the output.
logging.getLogger("olevba").setLevel(logging.CRITICAL)
logging.getLogger("olefile").setLevel(logging.CRITICAL)


# --- Lists and rules -------------------------------------------------------------------------


@cache
def _extensions(name: str) -> frozenset[str]:
    text = files("litir.data").joinpath(name).read_text(encoding="utf-8")
    return frozenset(line.strip().lower() for line in text.splitlines() if line.strip())


def _kind_of_extension(ext: str) -> str | None:
    if ext in _extensions("file_extensions_executables.txt"):
        return EXECUTABLE
    if ext in _extensions("file_extensions_macros.txt"):
        return OFFICE
    if ext in _extensions("file_extensions_common_archives.txt"):
        return ARCHIVE
    return _OTHER_KINDS.get(ext)


def load_yara(folder: Path) -> yara_x.Rules:
    """Compile every `.yar` file in `folder`. Includes are off: a rule cannot read another file."""
    compiler = yara_x.Compiler()
    compiler.enable_includes(False)
    for path in sorted(folder.glob("*.yar")):
        compiler.add_source(path.read_text(encoding="utf-8"), origin=path.name)
    return compiler.build()


# --- Names -----------------------------------------------------------------------------------


def shown_name(name: str) -> str:
    """The name as it can be printed: direction controls written out, then defanged."""
    for char in BIDI:
        name = name.replace(char, f"<U+{ord(char):04X}>")
    return defang(name)


def _extensions_of(name: str) -> list[str]:
    # Windows drops trailing dots and spaces, so "a.pdf.exe . " runs as an .exe.
    bare = name.lower().rstrip(" .")
    for char in BIDI:
        bare = bare.replace(char, "")
    return [part.strip() for part in bare.split(".")[1:]]


@dataclass(frozen=True)
class NameFacts:
    executable: bool
    double_extension: bool
    rtlo: bool
    kind: str | None


def name_facts(name: str | None) -> NameFacts:
    if not name:
        return NameFacts(False, False, False, None)
    exts = _extensions_of(name)
    last = exts[-1] if exts else ""
    executable = last in _extensions("file_extensions_executables.txt")
    # "invoice.pdf.exe": an executable behind a name that ends in something harmless-looking.
    decoy = len(exts) >= 2 and exts[-2].isalnum() and 2 <= len(exts[-2]) <= 5
    double = executable and decoy and exts[-2] not in _extensions("file_extensions_executables.txt")
    return NameFacts(executable, double, any(c in name for c in BIDI), _kind_of_extension(last))


# --- Bytes -----------------------------------------------------------------------------------


def _zip(payload: bytes) -> zipfile.ZipFile | None:
    if not payload.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return None
    try:
        return zipfile.ZipFile(io.BytesIO(payload))
    except (zipfile.BadZipFile, ValueError, OSError, EOFError):
        return None


def _is_msi(payload: bytes) -> bool:
    """An OLE file that is a Windows Installer package: by the root's class or the stream names."""
    try:
        ole = olefile.OleFileIO(payload)
    except Exception:  # noqa: BLE001 -- olefile raises many types on a malformed file
        return False
    try:
        if ole.root.clsid in _MSI_CLASSES:
            return True
        # Installer databases encode their stream names in U+3800 to U+4840; Office never does.
        return any(
            0x3800 <= ord(char) <= 0x4840
            for path in ole.listdir(streams=True, storages=True)
            for char in "".join(path)
        )
    except Exception:  # noqa: BLE001
        return False
    finally:
        ole.close()


def real_kind(payload: bytes) -> tuple[str | None, str | None]:
    """The kind of file the bytes are, and a label for the verdict, such as "executable (.exe)"."""
    archive = _zip(payload)
    if archive is not None:
        # puremagic calls every ZIP an Office file; the names inside tell the two apart. Only a
        # full package counts as Office, because an Office file is not checked as an archive.
        names = archive.namelist()[:MAX_ZIP_ENTRIES]
        if {"[Content_Types].xml", "_rels/.rels"} <= set(names) and any(
            name.startswith(_OOXML_PARTS) for name in names
        ):
            return OFFICE, "office (Office Open XML)"
        if "META-INF/MANIFEST.MF" in names:
            return EXECUTABLE, "executable (.jar)"
        return ARCHIVE, "archive (.zip)"
    if payload.startswith(_OLE):  # puremagic names a guess (".wb3"); the format is the fact
        if _is_msi(payload):
            return EXECUTABLE, "executable (.msi)"
        return OFFICE, "office (OLE compound file)"
    try:
        matches = puremagic.magic_string(payload)
    except (puremagic.PureError, ValueError):
        return None, None
    for match in matches:  # the first match whose extension is a kind we compare
        ext = match.extension.lstrip(".").lower()
        kind = _kind_of_extension(ext)
        if kind:
            return kind, f"{kind} (.{ext})"
    if matches:
        return None, matches[0].mime_type or matches[0].extension or None
    return None, None


def _declared_kind(declared: str) -> str | None:
    declared = declared.lower()
    if declared in _DECLARED_KINDS:
        return _DECLARED_KINDS[declared]
    if declared.startswith("image/"):
        return IMAGE
    if declared.startswith(("application/vnd.ms-", "application/vnd.openxmlformats-officedocument")):
        return OFFICE
    return None


def _too_big_to_unpack(archive: zipfile.ZipFile) -> bool:
    infos = archive.infolist()
    sizes = [info.file_size for info in infos[:MAX_ZIP_ENTRIES]]
    return (
        len(infos) > MAX_ZIP_ENTRIES
        or any(size > MAX_MEMBER_BYTES for size in sizes)
        or sum(sizes) > MAX_UNPACKED_BYTES
    )


def has_macros(payload: bytes) -> bool | None:
    """VBA macros (olevba), or Excel 4 macro sheets. Encrypted documents are not decrypted.

    None when the file is a ZIP that would unpack past the size limits: olevba is not run then.
    """
    archive = _zip(payload)
    if archive is not None:
        if any(
            name.lower().startswith(("xl/macrosheets/", "xl/intlmacrosheets/"))
            for name in archive.namelist()[:MAX_ZIP_ENTRIES]
        ):
            return True
        if _too_big_to_unpack(archive):
            return None
    parser = None
    try:
        parser = VBA_Parser("attachment", data=payload)
        if parser.type == TYPE_TEXT:
            # olevba reads any file it does not recognise as VBA source and then reports macros
            # in it, so a text file would count. Only a real Office container counts here.
            return False
        return bool(parser.detect_vba_macros() or parser.detect_xlm_macros())
    except Exception:  # noqa: BLE001 -- not an Office file, or one olevba cannot read
        return False
    finally:
        if parser is not None:
            parser.close()


def yara_hits(payload: bytes, rules: yara_x.Rules | None) -> tuple[str, ...] | None:
    """The names of the rules that match; None when the scan ran past its time limit."""
    if rules is None:
        return ()
    scanner = yara_x.Scanner(rules)
    scanner.set_timeout(YARA_TIMEOUT)
    try:
        return tuple(sorted(m.identifier for m in scanner.scan(payload).matching_rules))
    except yara_x.TimeoutError:
        return None
    except yara_x.ScanError:
        return ()


def pdf_text(payload: bytes) -> tuple[str, bool]:
    """The text of the first pages of a PDF, and whether every one of them was read.

    pypdf runs in a child process (`pdf_worker.py`), which is killed at the deadline. Past the
    deadline, when no child can be started, or when the child fails, the reading is incomplete;
    when pypdf fails part way, the pages read before the failure are kept.
    """
    try:
        done = subprocess.run(  # a fixed command; the PDF goes in on stdin
            _PDF_WORKER, input=payload, capture_output=True, timeout=PDF_BUDGET, check=False
        )
    except subprocess.TimeoutExpired:  # run() has killed the child
        return "", False
    except OSError:  # no child process could be started
        return "", False
    if done.returncode not in (0, PARTIAL):  # the child failed: its output may be cut short
        return "", False
    return done.stdout.decode("utf-8", errors="replace"), done.returncode == 0


@dataclass(frozen=True)
class ArchiveFacts:
    names: tuple[str, ...]  # every name inside, as sent, up to MAX_ZIP_ENTRIES
    encrypted: bool
    truncated: bool  # more than MAX_ZIP_ENTRIES entries, so the rest were not checked


def archive_facts(payload: bytes) -> ArchiveFacts | None:
    """The names inside a ZIP, one level deep. Called for plain archives, not Office files."""
    archive = _zip(payload)
    if archive is None:
        return None
    every = archive.infolist()
    infos = every[:MAX_ZIP_ENTRIES]
    return ArchiveFacts(
        tuple(info.filename for info in infos),
        any(info.flag_bits & 0x1 for info in infos),
        len(every) > MAX_ZIP_ENTRIES,
    )


# --- Findings --------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Facts:
    attachment: Attachment
    sha256: str
    kind: str | None
    real_type: str | None
    type_mismatch: bool
    macros: bool
    yara: tuple[str, ...]
    text_chars: int
    archive: ArchiveFacts | None
    names: tuple[NameFacts, ...]  # the attachment's own name, then each name inside an archive
    incomplete: bool  # a check could not finish


def _entry_facts(path: str) -> NameFacts:
    """A name inside an archive: the extension from the last part, direction controls anywhere."""
    facts = name_facts(path.rsplit("/", 1)[-1])
    return replace(facts, rtlo=any(char in path for char in BIDI))


def _facts(attachment: Attachment, rules: yara_x.Rules | None) -> _Facts:
    payload = attachment.payload
    kind, label = real_kind(payload)
    own = name_facts(attachment.filename)
    # What the reader is told: the name's extension and the declared type, each when known.
    claimed = {k for k in (own.kind, _declared_kind(attachment.content_type)) if k}
    archive = archive_facts(payload) if kind == ARCHIVE else None
    inside = tuple(_entry_facts(n) for n in archive.names) if archive else ()
    macros = has_macros(payload) if kind == OFFICE else False
    yara = yara_hits(payload, rules)
    text, text_read = pdf_text(payload) if kind == PDF else ("", True)
    return _Facts(
        attachment=attachment,
        sha256=hashlib.sha256(payload).hexdigest(),
        kind=kind,
        real_type=label,
        type_mismatch=bool(kind) and any(k != kind for k in claimed),
        macros=bool(macros),
        yara=yara or (),
        text_chars=len(text),
        archive=archive,
        names=(own, *inside),
        incomplete=macros is None
        or yara is None
        or not text_read
        or bool(archive and archive.truncated),
    )


def _executable(f: _Facts) -> bool:
    return f.kind == EXECUTABLE or any(n.executable for n in f.names)


def scan(email: ParsedEmail, rules: yara_x.Rules | None = None) -> tuple[_Facts, ...]:
    """Every check on every attachment, once. Pass the result to `check` and to
    `attachment_findings`, so the score and the verdict's findings come from the same scan: a
    second scan can time out where the first did not."""
    return tuple(_facts(a, rules) for a in email.attachments)


def check(
    email: ParsedEmail,
    rules: yara_x.Rules | None = None,
    scanned: tuple[_Facts, ...] | None = None,
) -> dict[str, object]:
    """The attachment facts the rules read. Each is None when the email has no attachment."""
    keys = (
        "executable", "double_extension", "rtlo_filename", "type_mismatch", "macros",
        "yara_match", "encrypted_archive", "scan_incomplete",
    )
    if not email.attachments:
        return dict.fromkeys(keys)
    facts = scan(email, rules) if scanned is None else scanned
    return {
        "executable": any(_executable(f) for f in facts),
        "double_extension": any(n.double_extension for f in facts for n in f.names),
        "rtlo_filename": any(n.rtlo for f in facts for n in f.names),
        "type_mismatch": any(f.type_mismatch for f in facts),
        "macros": any(f.macros for f in facts),
        "yara_match": any(f.yara for f in facts),
        "encrypted_archive": any(f.archive and f.archive.encrypted for f in facts),
        "scan_incomplete": any(f.incomplete for f in facts),
    }


def attachment_findings(
    email: ParsedEmail,
    rules: yara_x.Rules | None = None,
    intel: Intel | None = None,
    scanned: tuple[_Facts, ...] | None = None,
) -> tuple[AttachmentFinding, ...]:
    """The verdict's `attachments`, every name defanged, with what `intel` says of each hash."""
    return tuple(
        AttachmentFinding(
            filename=shown_name(f.attachment.filename) if f.attachment.filename else None,
            sha256=f.sha256,
            declared_type=defang(f.attachment.content_type) or None,
            real_type=f.real_type,
            executable=_executable(f),
            double_extension=any(n.double_extension for n in f.names),
            rtlo_filename=any(n.rtlo for n in f.names),
            type_mismatch=f.type_mismatch,
            macros=f.macros,
            yara_hits=f.yara,
            extracted_text_chars=f.text_chars,
            archive_entries=tuple(shown_name(n) for n in f.archive.names[:MAX_ENTRIES])
            if f.archive
            else (),
            encrypted_archive=bool(f.archive and f.archive.encrypted),
            scan_incomplete=f.incomplete,
            intel=intel.lookup("file", f.sha256) if intel else (),
        )
        for f in (scan(email, rules) if scanned is None else scanned)
    )
