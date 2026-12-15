# Synthetic emails

Written for Litir to test the rules that no public sample triggers. Every name is reserved
(D-135): `example.com`, `example.net` and `example.org` (RFC 2606) and `.test` (RFC 6761), so none reaches a real
person or host. MIT, like the rest of this repository.

| File | What it tests |
| --- | --- |
| `reply_to_mismatch.eml` | Reply-To on another organisation's domain |
| `reply_to_same_org.eml` | Reply-To on a subdomain of the From domain: not a mismatch |
| `return_path_mismatch.eml` | Return-Path on another organisation's domain |
| `address_in_display_name.eml` | A display name that holds a different address |
| `new_domain.eml` | A From domain registered nine days before the test date (the rule tests give fixed RDAP answers) |
| `link_text_mismatch.eml` | A link whose text names one organisation's domain and goes to another's |
| `link_text_matches.eml` | A link whose text names the same organisation it goes to: not a mismatch |
| `attachment_double_extension.eml` | `invoice.pdf.exe`, declared as a PDF: a PE header and no code |
| `attachment_rtlo.eml` | A right-to-left override that shows `invoice<U+202E>fdp.exe` as `invoiceexe.pdf` |
| `attachment_vba_macro.eml` | A PowerPoint 97-2003 file with VBA: oletools' `sample_with_vba.ppt` |
| `attachment_xlm_macro.eml` | An `.xlsm` with an Excel 4 macro sheet: oletools' `excel4_sample_macro.xlsm` |
| `attachment_zip_executable.eml` | A ZIP holding `scans/scan.pdf.exe` (a PE header), with that entry marked encrypted |
| `attachment_html_login.eml` | An HTML attachment with a password form |
| `attachment_clean_pdf.eml` | A one-page PDF with a line of text: fires no attachment rule |
| `attachment_zip_bomb.eml` | A `.docx` whose `word/vbaProject.bin` (an OLE header, then zeros) unpacks to 30 MB from 30 KB: past the unpack limit, so olevba is not run |
| `intel_listed_link.eml` | A link the rule tests' fixed intel answers call listed on URLhaus and flagged by 12 VirusTotal engines |
| `intel_few_detections.eml` | A link the fixed answers call flagged by 2 VirusTotal engines: suspicious, not phishing |
| `parse_too_many_parts.eml` | 201 MIME parts, one past the parser's limit: no body is read |

The two macro files come unchanged from the oletools test data (`tests/test-data/`, commit
`ec102609`), BSD licence in `LICENSE-oletools.md`: `sample_with_vba.ppt` (SHA-256
`618644f5fe56d83b13cbc0f95f944a88617ab096088fbfcc52d395ef84424ea4`) and
`excel4_sample_macro.xlsm` (SHA-256 `3f16769b86052ad7f75261664b8433fbec5abad7025271fa95e1b08c81bfa662`).
Their macros are harmless test code. The emails are otherwise written for Litir, and their
"executables" are bare PE headers that cannot run.
