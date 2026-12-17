# Benign set

Thirty synthetic legitimate emails, for the false-positive rate (task 12, D-148). They are the
`clean` tier in `corpus/tiers.yml`. `scripts/make_benign.py` writes every file, and
`tests/test_benign.py` rebuilds them and compares the bytes. To change an email, change the
script and run it again:

```sh
uv run python scripts/make_benign.py
```

Every sender, link and address uses a reserved name (D-135). The fictional organisations are under
`.test` (RFC 6761). The shared services (a help desk, a mailing list host, a bulk sender, a
documents service, a signing service) are under `example.com`, `example.net` and `example.org`
(RFC 2606). Real brands appear only in body text, where real mail names them ("Paid with PayPal",
"the Microsoft Teams app"). MIT, like the rest of this repository.

## Result

Measured on 2026-12-12, offline (`uv run litir analyze corpus/`), with the rules as they were at
the end of task 11 and no tuning (D-148):

- **False-positive rate: 7 of 30 flagged (23.3%)**, all 7 suspicious and none phishing.
- The 20 everyday emails: none flagged.
- The 10 hard cases: 7 flagged, 3 scored under the suspicious band.

The rules were not changed to bring this number down. Tuning against the same 30 emails that
measure the rate would make the rate measure nothing; a later task can tune with a fresh set held
back for the measurement.

## Everyday mail (20)

| File | What it is | Score |
| --- | --- | --- |
| `order_receipt.eml` | A shop receipt, HTML and text, "Paid with PayPal" | 0 |
| `shipping_update.eml` | Out for delivery, with a tracking link | 0 |
| `newsletter_monthly.eml` | A newsletter with an inline logo and one-click unsubscribe | 0 |
| `password_reset.eml` | A reset the user asked for, with a 30-minute link | 0 |
| `two_factor_code.eml` | A sign-in code, no links | 0 |
| `account_security_alert.eml` | "New sign-in to your account", with a link to change the password | 0 |
| `bank_statement_ready.eml` | "Your statement is ready, sign in to view it" | 0 |
| `subscription_renewal.eml` | "Your plan renews in 7 days", with a link to change the card | 0 |
| `hr_policy_notice.eml` | An internal policy notice with a `.docx` (no macros) | 0 |
| `it_maintenance_notice.eml` | Planned maintenance, nothing to do | 0 |
| `colleague_lunch.eml` | A reply in a thread between two colleagues | 0 |
| `forwarded_delivery.eml` | A delivery email forwarded as an attached message | 0 |
| `school_newsletter.eml` | End-of-term dates from a school | 0 |
| `utility_bill.eml` | A bill as a PDF | 0 |
| `event_ticket.eml` | Concert tickets as a PDF | 0 |
| `survey_request.eml` | "How did we do?" after a delivery | 0 |
| `supplier_invoice.eml` | A supplier's invoice as a PDF | 0 |
| `meeting_invite.eml` | A calendar invitation (`text/calendar` and an `.ics`) | 0 |
| `meeting_minutes.eml` | Minutes as `minutes.2026-12-10.final.pdf`: dots in a harmless name | 0 |
| `family_photos_zip.eml` | A ZIP of two photos from a relative | 0 |

## Hard cases (10): legitimate mail that looks like phishing to a rule

| File | Why real mail does this | Rules fired | Score |
| --- | --- | --- | --- |
| `click_tracking_links.eml` | A bulk sender rewrites each link to count clicks, so the link text shows the shop and the link goes to the bulk sender; its bounce address is the Return-Path | `url-text-href-mismatch`, `sender-return-path-mismatch` | 50 |
| `docs_comment_notification.eml` | A documents service puts the commenter's address in the display name | `sender-address-in-display-name` | 40 |
| `e_invoice_embedded_xml.eml` | An e-invoice in the Factur-X style: the PDF carries the invoice data (number, parties, total) as an embedded XML file. A mock: the XML follows the Cross Industry Invoice shape, but the file is not a conforming Factur-X (no PDF/A-3, few fields) | `attachment-yara-match` (`pdf_active_content`, for the embedded file) | 40 |
| `encrypted_payslip_zip.eml` | A payroll provider sends payslips in an encrypted ZIP, the password sent another way | `attachment-encrypted-archive` | 30 |
| `internationalised_sender.eml` | A shop on an internationalised domain name, in punycode | `sender-punycode-domain` | 30 |
| `locked_bank_statement.eml` | A bank statement PDF locked with the customer's date of birth | `attachment-scan-incomplete` | 30 |
| `mailing_list_reply_to.eml` | A mailing list sets Reply-To to the list and bounces to its own address | `sender-reply-to-mismatch`, `sender-return-path-mismatch` | 30 |
| `helpdesk_reply_to.eml` | Help desk software takes replies on its own domain | `sender-reply-to-mismatch` | 20 |
| `e_signature_request.eml` | A signing service sends from its own domain and sets Reply-To to the person who sent the document | `sender-reply-to-mismatch` | 20 |
| `bulk_sender_return_path.eml` | A newsletter sent through a bulk sender, whose bounce address is the Return-Path | `sender-return-path-mismatch` | 10 |

The test checks that each hard case is what it claims: the statement opens only with its
password, the ZIP decrypts with its password and its CRC matches, and the e-invoice's XML names the same buyer and total as its PDF.

## What this set does not measure

- **Authentication.** The run is offline, so SPF, DKIM and DMARC are not checked, and no rule
  reads them yet. With `--live` none of these emails would pass: the `.test` names have no DNS,
  and the emails carry no DKIM signature (the one live run on 2026-12-11 gave DMARC fail for
  `example.com`, which publishes `p=reject`).
- **Domain age.** RDAP is not asked offline, so `sender-new-domain` cannot fire.
- **Shorteners, free hosting and macros.** The shortener and free-hosting lists are real domains,
  and a link to one would break the reserved-name rule. A legitimate spreadsheet with a macro
  needs a VBA project; the set has none. These rules have no false-positive measure yet.
- **Link text under `.test`.** Link text counts as a domain only when it ends in a public suffix,
  and `.test` is not on the list. That is why `click_tracking_links.eml` uses `shop.example.org`.
- **The mix.** Ten hard cases in thirty is a choice (D-148), not a measure of a real inbox. The
  rate says which kinds of legitimate mail each rule catches, not how often an analyst will see
  them.
