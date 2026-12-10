# Data model

Milestone 1 has no database. The engine reads a raw `.eml` and writes one `Verdict` as JSON. The UI
and the demo read those files. One organisation only (programme non-goal 8), so no tenant field.

## Verdict

One per message. The models are in `src/litir/verdict.py`: strict types, unknown fields
rejected, and no change after a verdict is built (D-137). Lists are stored as tuples.

| Field | Type | Notes |
| --- | --- | --- |
| `message_id` | string | SHA-256 of the raw bytes. The `Message-ID` header is attacker-controlled, so it is a field, not the key |
| `header_message_id` | string or null | The `Message-ID` header as sent |
| `analysed_at` | UTC timestamp | |
| `engine_version` | string | Ties the verdict to the rules that produced it |
| `score` | integer, 0 to 100 | Sum of the fired rules' weights, capped |
| `label` | `phishing`, `suspicious`, `clean` | From fixed score bands; the bands are in `rules/` |
| `rules_fired` | list of `RuleHit` | Empty for a clean message |
| `auth` | `AuthResults` | |
| `sender` | `SenderSignals` | |
| `urls` | list of `UrlFinding` | |
| `attachments` | list of `AttachmentFinding` | |
| `iocs` | list of `Ioc` | Defanged |

## Parts

- **`RuleHit`:** `rule_id`, `name`, `weight`, `reason` (one sentence that names the evidence),
  `attack_technique` (`T1566.001` or `T1566.002`).
- **`AuthResults`:** `spf`, `dkim`, `dmarc`, `arc`, each an `AuthCheck`: `result` (`pass`,
  `fail`, `none` or `error`) and a `detail` string; plus `receiver_header`, the receiving server's own `Authentication-Results`, kept
  separately because the two can disagree.
- **`SenderSignals`:** `from_address`, `display_name`, `reply_to`, `return_path`, `mismatches`
  (list), `lookalike_of` (a watchlist domain or null), `domain_age_days` (null when RDAP has no
  answer).
- **`UrlFinding`:** `defanged_url`, `visible_text`, `text_href_mismatch`, `shortener`,
  `free_hosting`, `intel` (list of `IntelResult`: `source`, `checked_at` in UTC, `result`; task 10
  sets the source names).
- **`AttachmentFinding`:** `filename` (as sent, including any right-to-left override characters,
  shown escaped), `sha256`, `declared_type`, `real_type`, `type_mismatch`, `macros`, `yara_hits`,
  `extracted_text_chars` (the text itself is not stored in the verdict).
- **`Ioc`:** `kind` (`url`, `domain`, `ip`, `sha256`, `email`), `value` (defanged), `source_field`.

## Defanged fields

`UrlFinding.defanged_url`, `Ioc.value`, and the sender's `from_address`, `reply_to`,
`return_path` and `lookalike_of` refuse a value with a scheme (`://`), a dot or an `@` outside
brackets. The dots include the three that IDNA also treats as dots (`。`, `．`, `｡`). A refused
value is never quoted in the error (D-137).

Free-text fields can still carry a domain: `display_name`, `visible_text`, `header_message_id`,
`receiver_header`, each `detail`, `mismatches` and `filename`. Task 8 decides how those are
defanged.

## Rules

`rules/*.yml`, one rule per file: `id`, `name`, `description`, `weight`, `attack_technique`, the
condition, and the test emails that must fire it and must not fire it. The condition format is
settled in the rules task, before the second rule exists.
