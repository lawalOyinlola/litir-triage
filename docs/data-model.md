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
| `label` | `phishing`, `suspicious`, `clean` | From fixed score bands in `rules/bands.yml` |
| `rules_fired` | list of `RuleHit` | Empty for a clean message |
| `auth` | `AuthResults` | |
| `sender` | `SenderSignals` | |
| `urls` | list of `UrlFinding` | |
| `attachments` | list of `AttachmentFinding` | |
| `iocs` | list of `Ioc` | Defanged |

## Parts

- **`RuleHit`:** `rule_id`, `name`, `weight`, `reason` (one sentence that names the evidence),
  `attack_technique` (`T1566.001` by attachment, `T1566.002` by link, or the parent `T1566` for a
  rule that reads only the sender, D-138).
- **`AuthResults`:** `spf`, `dkim`, `dmarc`, `arc`, each an `AuthCheck`: `result` (`pass`,
  `fail`, `none` or `error`) and a `detail` string; plus `receiver_header`, the newest
  `Authentication-Results` header whose authserv-id names a trusted host. It is unverified: a
  sender can write that name too, so it is the receiver's own header only if the receiver removes
  such copies from incoming mail (RFC 8601 section 5). It is kept for comparison and never changes
  the four results. Built by `src/litir/auth.py` (D-140); each `detail` and the receiver header
  are defanged.
- **`SenderSignals`:** `from_address`, `display_name`, `reply_to`, `return_path`, `mismatches`
  (list), `lookalike_of` (a watchlist domain or null), `domain_age_days` (null when RDAP has no
  answer). Built by `src/litir/sender.py` (task 7, D-141). `mismatches` holds fixed sentences:
  the Reply-To or Return-Path domain differs from the From domain (compared by organisational
  domain), the display name holds a different address, or the display name names a watchlist
  brand from another domain.
- **`UrlFinding`:** `defanged_url`, `visible_text`, `text_href_mismatch`, `shortener`,
  `free_hosting`, `intel` (list of `IntelResult`: `source`, `checked_at` in UTC, `result`; task 10
  sets the source names).
- **`AttachmentFinding`:** `filename` (as sent, including any right-to-left override characters,
  shown escaped), `sha256`, `declared_type`, `real_type`, `type_mismatch`, `macros`, `yara_hits`,
  `extracted_text_chars` (the text itself is not stored in the verdict).
- **`Ioc`:** `kind` (`url`, `domain`, `ip`, `sha256`, `email`), `value` (defanged), `source_field`.

## Defanged fields

`UrlFinding.defanged_url`, `Ioc.value`, and the sender's `from_address`, `reply_to`,
`return_path` and `lookalike_of` refuse a value that has, outside brackets:

- `://`, a dot or an `@`. The dots include the three that IDNA also treats as dots (`。`, `．`,
  `｡`).
- A scheme a browser or mail client opens, followed by a bare colon, in any letter case:
  `http`, `https`, `ftp`, `ftps`, `ws`, `wss`, `file`, `javascript`, `vbscript`, `data` and
  `mailto`. So `https:host` is refused and `hxxps[:]host` is accepted.
- A standalone IPv6 address with its colons. `2001[:]db8[:][:]1` is accepted, and so is an
  address in square brackets, `[2001:db8::1]`, the host of a URL whose scheme is defanged.

A refused value is never quoted in the error (D-137). Nor is the name of an unknown field, which
the error shows as `<unknown field>`.

Free-text fields can still carry a domain: `display_name`, `visible_text`, `header_message_id`,
`mismatches` and `filename`. Task 8 decides how those are defanged. The authentication `detail`
strings and `receiver_header` are already defanged (task 6).

## Rules

`rules/*.yml`, one rule per file, named after its `id`: `id`, `name`, `description`, `reason`,
`weight` (1 to 100), `attack_technique`, the condition (`when`), and the test emails that must fire
it (`tests.fires`) and must not (`tests.quiet`), all inside `corpus/`. The loader and the format are
in `src/litir/rules.py` (D-138).

A condition is a leaf or a group. A leaf is `field`, `op` and `value`: the field must be in
`src/litir/signals.py` and the operator one of `equals`, `in`, `contains`, `starts_with`,
`ends_with` and `exists`. `gt` and `lt` are reserved for integer fields; no field is an integer
yet, so no rule can use them.
Boolean fields (`sender.reply_to_differs`, say) take `equals: true`. A group is `all`, `any` (each a list of conditions) or `not`
(one condition). There is no regex operator.

`rules/watchlist.yml` is not a rule: it lists the brands the sender checks protect, each with a
`name` and every domain it sends from (`brands: [{name, domains}]`). A brand's subdomains count as
its own. A From domain counts as a lookalike when its name, left of the public suffix, has the
same UTS #39 skeleton as a brand domain's name (look-alike characters mapped, accents and case
dropped), is one edit from it (names of five letters or more), or holds it as one
hyphen-separated part (names of four letters or more). Names under three letters are not compared.

The score is the sum of the fired weights, capped at 100. `rules/bands.yml` sets where each label
starts: clean at 0, suspicious at 30, phishing at 70.
