"""Read the text of a PDF in a child process (task 9, D-143).

`attachments.pdf_text` starts this module with `python -I -m litir.pdf_worker` and kills it at
the deadline. pypdf checks no clock inside a page, so a hostile page could keep it busy for as
long as the page asks; only a separate process can be stopped part way through. This module
imports only pypdf, so the child starts quickly.

Input: the PDF bytes on stdin. Output: the text of the first MAX_PDF_PAGES pages on stdout,
UTF-8, pages joined by a newline. Exit status 0 when every page up to the limit was read, or
PARTIAL when pypdf failed part way: the output then holds the pages read before the error.
"""

import io
import logging
import sys

from pypdf import PdfReader

MAX_PDF_PAGES = 20
PARTIAL = 10  # exit status; Python itself uses 1 and 2


def main() -> None:
    logging.disable(logging.CRITICAL)  # pypdf's complaints about a malformed file are not output
    parts, status = [], 0
    try:
        # pypdf opens an encrypted PDF with the empty user password, as every viewer does. A real
        # password stops the reading here, which counts as partial.
        reader = PdfReader(io.BytesIO(sys.stdin.buffer.read()), strict=False)
        for number, page in enumerate(reader.pages):
            if number == MAX_PDF_PAGES:
                break
            parts.append(page.extract_text() or "")
    except Exception:  # noqa: BLE001 -- pypdf raises many types on a hostile PDF; keep the pages read
        status = PARTIAL
    sys.stdout.buffer.write("\n".join(parts).encode("utf-8", errors="replace"))
    sys.stdout.buffer.flush()
    sys.exit(status)


if __name__ == "__main__":
    main()
