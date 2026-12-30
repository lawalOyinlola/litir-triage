# Data model

Milestone 1 has no database. The engine reads a raw `.eml` and writes one `Verdict` as JSON. The UI
and the demo read those files. One organisation only (programme non-goal 8), so no tenant field.

## Verdict

One per message. The models are in `src/litir/verdict.py`: strict types, unknown fields
rejected, and no change after a verdict is built (D-137). Lists are stored as tuples.

| Field | Type | Notes |
| --- | --- | --- |
| `message_id` | string | SHA-256 of every byte of the file, a file past the 25 MB limit included. The `Message-ID` header is attacker-controlled, so it is a field, not the key |
| `header_message_id` | string or null | The `Message-ID` header as sent, defanged; a byte that is not UTF-8 becomes U+FFFD |
| `subject` | string or null | The first `Subject` header: encoded words decoded, control characters made spaces, at most 1,000 characters, direction controls written out (`<U+202E>`), then defanged (D-152) |
| `sent_at` | UTC timestamp or null | The first `Date` header in UTC; null when it is missing or cannot be read. The sender writes it, so it can be wrong or in the future: the UI marks a date after `analysed_at` (D-152) |
| `analysed_at` | UTC timestamp | |
| `engine_version` | string | Ties the verdict to the rules that produced it |
| `parse_limit` | `size`, `depth`, `parts` or null | The parser limit that stopped the read. When set, no body, link or attachment was read, so empty `urls` and `attachments` mean "not checked", not "none"; the UI says so (the PR #17 review) |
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
  are defanged. Without `--live` the CLI makes no DNS lookup: each result is `none` with the
  detail "not checked: no DNS lookups without --live", and the rules see no auth signals
  (D-146).
- **`SenderSignals`:** `from_address`, `display_name`, `reply_to`, `return_path`, `mismatches`
  (list), `lookalike_of` (a watchlist domain or null), `domain_age_days` (null when RDAP has no
  answer). Built by `src/litir/sender.py` (task 7, D-141). `mismatches` holds fixed sentences:
  the Reply-To or Return-Path domain differs from the From domain (compared by organisational
  domain), the display name holds a different address, or the display name names a watchlist
  brand from another domain.
- **`UrlFinding`:** `defanged_url`, `visible_text` (the text of the `<a>`, or an `<area>`'s
  `alt`, cut to 200 characters, then defanged), `text_href_mismatch`, `shortener`, `free_hosting`,
  `intel` (list of `IntelResult`, below). Built by `src/litir/urls.py` (task 8, D-142), one per distinct URL, at most 200:
  - Links come from `<a>` and `<area>` `href`, `<form>` `action` and `<meta>` refresh, made
    absolute against `<base href>`, and from text (in plain-text parts and in HTML outside
    `<a>`): `http`, `https` and `ftp` URLs, `www.` names and bare names that end in a public
    suffix. The HTML parser is Lexbor (`selectolax`), which follows the WHATWG standard.
  - The host is read as a browser reads it (WHATWG URL standard): tabs and line breaks dropped,
    a backslash is a slash, any number of slashes may come before the host,
    the user name before an `@` skipped, percent escapes and IDNA undone. A Microsoft Safe Links
    wrapper is removed, so the finding is the link inside it.
  - `text_href_mismatch`: the visible text names a domain of another organisation (public suffix
    list) than the link's host. Click-tracking redirects in real marketing mail also do this.
  - `shortener` and `free_hosting`: the host, or a domain it is under, is in Sublime Security's
    `url_shorteners`, `free_file_hosts` or `free_subdomain_hosts` list. On a subdomain host the
    bare name and `www.` are the provider's own site and do not count.
- **`AttachmentFinding`:** `filename` (as sent, with direction controls written out as
  `<U+202E>`, then defanged), `sha256`, `declared_type` (the sender's Content-Type, defanged),
  `real_type` (from the bytes, such as `executable (.exe)`), `executable`, `double_extension`
  and `rtlo_filename` (the name checks below, for this file and the names inside it, so the UI
  can say which file a rule fired on), `type_mismatch`, `macros`,
  `yara_hits`, `extracted_text_chars` (the text itself is not stored in the verdict),
  `archive_entries` (names inside a ZIP, at most 50, defanged), `encrypted_archive`,
  `scan_incomplete` and `intel` (list of `IntelResult` for the SHA-256, task 10). Built by
  `src/litir/attachments.py` (task 9, D-143), which reads the bytes in memory and never opens,
  runs or writes a file:
  - Real type: puremagic, except for ZIP and OLE files. A ZIP is Office only when it holds
    `[Content_Types].xml`, `_rels/.rels` and a part under `word/`, `xl/`, `ppt/` or `visio/`;
    with `META-INF/MANIFEST.MF` it is a Java archive; otherwise it is an archive and its names
    are checked. An OLE file is an executable (`.msi`) when its root storage has a Windows
    Installer class or a stream name is encoded the way installers encode them, and Office
    otherwise.
  - `type_mismatch`: the kind of file in the bytes (executable, Office, PDF, archive, HTML or
    image) is not the kind the extension or the declared type claims.
  - `macros`: VBA found by oletools' olevba in an Office container, or an Excel 4 macro sheet.
    Encrypted documents are not decrypted. An Office ZIP that would unpack past 25 MB for one
    entry, 100 MB in all or 10,000 entries is not given to olevba.
  - `yara_hits`: the rules in `rules/yara/`, compiled by YARA-X with includes off, 5 seconds
    per file.
  - `extracted_text_chars`: pypdf, at most 20 pages, in a child process that is killed after
    5 seconds.
  - `scan_incomplete`: a check could not finish: the YARA scan or the PDF text ran past its
    time limit, pypdf failed or could not be started (the pages read before a failure still
    count), a PDF needs a password (the empty one is tried, as viewers do), an Office ZIP was
    past the unpack limits, or a ZIP had more than 10,000 entries. A timeout is not a YARA
    match.
  - Names: an executable extension, a double extension (`invoice.pdf.exe`, trailing dots and
    spaces ignored as Windows ignores them) and direction controls, for the attachment and
    each name inside a ZIP. Inside a ZIP the extension comes from the last part of the path
    and a direction control counts anywhere in it. Extension lists from Sublime Security (MIT), vendored with hashes.
- **`IntelResult`:** what URLhaus or VirusTotal says about a link or an attachment's SHA-256
  (task 10, D-145): `source` (`urlhaus` or `virustotal`), `checked_at` (UTC, when the answer was
  fetched, so a cached answer keeps its first time), `result` and `detections`. `result` is one of
  Litir's own words: `listed` and `not listed` (URLhaus; VirusTotal says `not listed` when it has
  no report), `detected` and `no detections` (VirusTotal), `not checked` (VirusTotal's day or 429
  limit; for the minute limit the request waits. Both limits are counted in the cache, so runs
  that share it share them) and `error` (no answer in 10 seconds, a rejected key or a body Litir cannot
  read). `detections` is the VirusTotal count of engines that call it malicious, else null.
  Built by `src/litir/intel.py`: lookups only, nothing uploaded; only the sources with a key in
  `.env` are asked; answers are cached for 24 hours in a SQLite file in the user's cache folder,
  keyed by the SHA-256 of the indicator, so the file holds no links; errors and skipped lookups
  are not cached.
- **`Ioc`:** `kind` (`url`, `domain`, `ip`, `sha256`, `email`), `value` (defanged), `source_field`.
  Built by `src/litir/analyze.py` (task 11): each URL, then its host (an `ip` or a `domain`), with
  `urls[n]`; each attachment's SHA-256 with `attachments[n]`; the From, Reply-To and Return-Path
  addresses with `sender.<field>`. Each kind and value appears once, at its first source.

## Bands (the reasons panel, task 17)

Not part of the verdict: `ui/data/bands.json`, written by `scripts/ui_data.py` from
`rules/bands.yml` (D-154), so the UI can say how a score became its label without its own copy of
the numbers. `clean` (always 0), `suspicious` and `phishing`: the score where each label starts.
The score is the sum of the fired rules' weights, capped at 100.

## Body (the email view, task 16)

Not part of the verdict: the UI fetches one per email from `ui/public/bodies/<message_id>.json`,
written by `scripts/ui_data.py` with `src/litir/view.py` (D-153).

| Field | Type | Notes |
| --- | --- | --- |
| `html` | string or null | The first HTML part, cleaned by nh3: allowed tags and attributes only, no `href`, `action`, `<base>` or `<meta>`, images only from `data:image/`, each link's defanged target in its `title`, URLs and addresses in the text defanged |
| `text` | string or null | The first plain-text part, URLs, domains and addresses defanged |
| `remote_images` | integer | Images from outside the email that were removed: each element with a remote `src`, `srcset`, `background` or CSS `url()` counts once, whatever it holds, and each remote `url()` in a `<style>` block counts once; `data:` and `cid:` sources (the email's own parts) are not counted |
| `cut` | boolean | A part was past 1,000,000 characters, or the parser stopped at a limit |

## Defanged fields

Every field whose text comes from the email is typed `Defanged` (D-137, D-142):
`UrlFinding.defanged_url` and `visible_text`, `Ioc.value`, `header_message_id`, `subject`, the sender's
`from_address`, `display_name`, `reply_to`, `return_path`, `mismatches` and `lookalike_of`, each
authentication `detail` and `receiver_header`, and `AttachmentFinding.filename`,
`declared_type` and `archive_entries` (D-143). Free text is
defanged in full, so a sentence keeps its words and every dot is in brackets ("Dr[.] Smith"). Each
of these fields refuses a value that has, outside brackets:

- `://`, a dot or an `@`. The dots include the three that IDNA also treats as dots (`。`, `．`,
  `｡`).
- A scheme a browser or mail client opens, followed by a bare colon, in any letter case:
  `http`, `https`, `ftp`, `ftps`, `ws`, `wss`, `file`, `javascript`, `vbscript`, `data` and
  `mailto`. So `https:host` is refused and `hxxps[:]host` is accepted.
- A standalone IPv6 address with its colons. `2001[:]db8[:][:]1` is accepted, and so is an
  address in square brackets, `[2001:db8::1]`, the host of a URL whose scheme is defanged.

A refused value is never quoted in the error (D-137). Nor is the name of an unknown field, which
the error shows as `<unknown field>`.

Not typed `Defanged`: `real_type`, which Litir writes from the bytes, and `yara_hits`, which
are rule names from `rules/yara/`; `IntelResult.result`, which is one of Litir's own words. The rule fields come from
the files in `rules/`, not from the email.

## Rules

`rules/*.yml`, one rule per file, named after its `id`: `id`, `name`, `description`, `reason`,
`weight` (1 to 100), `attack_technique`, the condition (`when`), and the test emails that must fire
it (`tests.fires`) and must not (`tests.quiet`), all inside `corpus/`. The loader and the format are
in `src/litir/rules.py` (D-138).

A condition is a leaf or a group. A leaf is `field`, `op` and `value`: the field must be in
`src/litir/signals.py` and the operator one of `equals`, `in`, `contains`, `starts_with`,
`ends_with` and `exists`, and `gt` and `lt` for integer fields (`sender.domain_age_days`).
Boolean fields (`sender.reply_to_differs`, `urls.shortener`, say) take `equals: true`. A group is `all`, `any` (each a list of conditions) or `not`
(one condition). There is no regex operator.

`rules/watchlist.yml` is not a rule: it lists the brands the sender checks protect, each with a
`name` and every domain it sends from (`brands: [{name, domains}]`). A brand's subdomains count as
its own. A From domain counts as a lookalike when its name, left of the public suffix, has the
same UTS #39 skeleton as a brand domain's name (look-alike characters mapped; invisible characters, accents and case
dropped), is one edit from it (names of five letters or more), or holds it as one
hyphen-separated part (names of four letters or more). Names under three letters are not compared.

The score is the sum of the fired weights, capped at 100. `rules/bands.yml` sets where each label
starts: clean at 0, suspicious at 30, phishing at 70.
