# Milestone 1: the analyzer

Order: engine first, then the UI (D-125). Each task ends with its check. Lawal decides each design
choice; the agent explains the options and logs the decision.

## Engine

1. [x] **By hand first (Lawal).** Done 2026-12-08. In Gmail, open one legitimate email, choose Show original, and
   read `Received` (bottom up), `Authentication-Results`, `Return-Path` and `Reply-To`. Check: say
   which server added the first `Received` line you trust, and why.
2. [x] **Public corpus.** Done 2026-12-08: 6 `sublime-rules` emails committed unchanged (D-131),
   a 500-email Phishing Pot sample by manifest (D-130), `scripts/fetch_corpus.py`. Checked: the
   rebuild matches every hash, a changed hash is refused, and no file outside the `.eml` files
   holds a phishing URL. Still open: whether the phishing simulation lab's GoPhish emails exist
   (D-128).
3. [x] **Parser.** Done 2026-12-09 (D-132): `src/litir/parse.py`, best effort with limits of
   25 MB, 10 nested levels and 200 parts. Checked: 14 tests pass, including all 6 sublime
   emails, a malformed `From` kept as a defect, each limit, and all 500 Phishing Pot emails
   parsed without a crash (200 of 506 corpus emails carry at least one defect).
4. [x] **Verdict models.** Done 2026-12-10 (D-137): `src/litir/verdict.py`, Pydantic 2.14.4,
   strict, unknown fields rejected, frozen, address fields defanged. Checked: a full verdict
   round-trips through JSON; 17 model tests pass, and switching off any one guard fails at least
   one of them.
5. [x] **Rules format.** Done 2026-12-10 (D-138): field and operator leaves under `all`, `any` and
   `not`, read with `yaml.safe_load`; bands in `rules/bands.yml`; first rule
   `sender-punycode-domain`. Checked: it fires on `punycode_robinhood` and stays quiet on
   `fedex_brand_impersonation`; a bad rule (unknown field or key, regex, path outside `corpus/`,
   a Python tag) is refused when it loads.
6. [x] **Authentication.** Done 2026-12-10 (D-140): `src/litir/auth.py`. dkimpy for DKIM and
   ARC, pyspf for SPF from the hop where mail entered the trusted receiving hosts, DMARC written
   here with the public suffix list, DNS through a resolver that tests replace with fixed records.
   Checked: a body changed after signing fails DKIM ("body hash mismatch"); a test-run key signs
   the email, so no key is committed; a forged Received header below an untrusted one is ignored.
7. [x] **Sender signals.** Done 2026-12-10 (D-141): From, Reply-To and Return-Path mismatches,
   display-name impersonation (a brand from another domain, or another address in the name),
   lookalike domains against `rules/watchlist.yml` (UTS #39 skeletons, one edit, or the brand as a
   hyphenated part), domain age over RDAP (off unless the CLI turns it on), and six rules.
   Encoded display names are decoded before addresses are read, and domains convert with
   IDNA2008 first (`faß` stays `xn--fa-hia`). Checked: `paypa1[.]invalid` and a punycode
   homoglyph are both caught (reserved names stand in for the brand, D-135).
8. [x] **URLs.** Done 2026-12-10 (D-142): `src/litir/urls.py`. Links from HTML (Lexbor through
   `selectolax`, as a browser parses it) and from text (schemes, `www.` and bare names with a
   public suffix); hosts read as a browser reads them; Safe Links unwrapped; link text compared
   with the target by organisational domain; Sublime's shortener and free-hosting lists vendored
   with their hashes; three rules. Every free-text verdict field is now typed `Defanged`.
   Checked: no output path prints an un-defanged URL (a test runs the sender and URL sections of
   every corpus email through the checker), and breaking each guard fails a test.
9. [x] **Attachments.** Done 2026-12-10 (D-143): `src/litir/attachments.py`. Hash; real type
   from the bytes (puremagic, with ZIP and OLE told apart); executable and double extensions and
   direction controls in names, inside a ZIP too; type mismatch against the name and the
   declared type; VBA and Excel 4 macros (olevba); YARA-X with four rules in `rules/yara/`; PDF
   text (pypdf, capped); seven rules. `declared_type` and the ZIP names are typed `Defanged`.
   Checked: a `.pdf.exe` and a macro document are both flagged (synthetic emails; the macro
   files are oletools' test samples), and breaking each guard fails a test.
10. [x] **Threat intel.** Done 2026-12-11 (D-145): `src/litir/intel.py`. URLhaus and
    VirusTotal lookups for each link and attachment SHA-256, lookups only; the standard library
    through `net.py`, the fenced path RDAP now shares; a SQLite cache (24 hours, keyed by hash,
    so it holds no links); VirusTotal's 4 a minute and 500 a day kept; three rules (URLhaus
    listed 70, VirusTotal 5 or more 70, 1 to 4 30). Checked: a second run over the synthetic
    emails makes no request (a fake fetcher counts them), and breaking each guard fails a test.
    Live check on 2026-12-11: VirusTotal gave 64 detections for the EICAR test file's hash and
    none for `hxxps[://]example[.]com/`; URLhaus listed a URL from its own recent list. After
    review, the VirusTotal limits are kept in the cache, so every run sharing it shares them.
11. [x] **CLI.** Done 2026-12-11 (D-146): `src/litir/cli.py` (argparse) and `analyze.py`.
    `litir analyze <file or folder>`: a file gives its JSON verdict; a folder gives a line per
    email and a summary. The summary gives the rate per tier only when the folder holds a
    `tiers.yml` (as `corpus/` does) or `--tiers` names one; else it gives one `All` line.
    `--json` gives JSON Lines. Offline unless `--live` (DNS, RDAP, and intel for each key set); `--receiver` passes
    `trusted_hosts` and `trusted_networks` to `check_auth`; the watchlist and YARA rules come
    from `rules/`. Checked: the README commands run in a fresh clone; tests prove no network
    call without `--live`, the watchlist and the receiver reach their checks, and breaking each
    guard fails a test. Offline, on the 506-email phishing tier: 76 flagged (15.0%), 15 of them
    phishing. One live run on a synthetic email: DNS, RDAP and both intel sources answered.
12. [x] **Benign set.** Done 2026-12-12 (D-148): `scripts/make_benign.py` writes 30 synthetic
    legitimate emails to `corpus/benign/`, the `clean` tier: 20 everyday emails and 10 hard
    cases (click tracking, a bulk sender's Return-Path, help desk and mailing list Reply-To, a
    locked statement, an encrypted payslip ZIP, a Factur-X e-invoice, a punycode sender).
    Reserved names only; real brands only in body text. Measured offline, untuned: 7 of 30
    flagged (23.3%), all suspicious, all hard cases; no everyday email flagged. Written down in
    `corpus/benign/README.md` with the rule behind each. Checked: a test rebuilds the set and
    compares the bytes, every host, address and link is reserved, and each hard case is real
    (the PDF opens only with its password, the ZIP decrypts, the e-invoice holds its XML).
13. [x] **CI.** Started 2026-12-09 (D-133): pytest, ruff and Gitleaks run on every pull request.
    On 2026-12-10 a ruleset made "Tests and lint" and "Secret scan" required on `main` (D-136).
    2026-12-17 (D-149): Semgrep 1.189.0 and Trivy 0.77.0 joined, both pinned and hash-checked.
    Any Semgrep result blocks, and so does a HIGH or CRITICAL with a fix; one Semgrep dependency
    CVE is accepted in `.trivyignore.yaml` until 2027-01-31. Checked locally: a planted MD5 call,
    a planted `jinja2==2.10` and a tree with no lockfile each fail their gate, and a planted fake
    token fails the Gitleaks command.

## UI

14. [x] **Design tokens and primitives.** Done 2026-12-17 (D-150): `ui/`, Next.js 16.5.3 with
    shadcn/ui on Radix. `PRODUCT.md` and `DESIGN.md` (D-151, "The Sorting Desk": ink on warm
    paper, light first) and their tokens in `ui/app/globals.css`; `VerdictBadge` gives each
    verdict a word, an icon and a colour. Checked: `ui/tests/tokens.test.ts` (Vitest) fails on
    a raw colour or an arbitrary value in the app's own files and on any token pair under 4.5:1;
    the home page is the token specimen sheet.
15. [x] **Triage list.** Done 2026-12-20 (D-152): `/` lists the 54 committed emails (sublime-rules,
    benign, synthetic), newest first by the Date header, with an All, Phishing, Suspicious and
    Clean filter; `/email/<message_id>` is one page per email, built ahead of time, with the
    reading pane's header (stamp and score, subject, sender, date). Up, Down, Home and End move
    between rows; a phone shows the list, then the email. The engine's `Verdict` gained `subject`
    (defanged, direction controls written out) and `sent_at`; `scripts/ui_data.py` writes
    `ui/data/verdicts.json`. Checked: Vitest renders the list and compares each row's stamp and
    order with the JSON; pytest rebuilds the JSON and compares the bytes; breaking the stamp, the
    order or a subject guard fails a test; a browser run confirmed the filter, the keys and the
    open row scrolled into view.
16. [x] **Sandboxed email view.** Done 2026-12-20 (D-153): three layers. `src/litir/view.py` cleans
    each body at build with nh3 (no `href`, `action`, `<base>` or `<meta>`, only `data:` images,
    links and addresses in the text defanged, each link's defanged target as its `title`); the
    iframe has an empty `sandbox`; the frame has its own CSP (`default-src 'none'; img-src data:;
    style-src 'unsafe-inline'`). HTML first, with a Plain text switch. Checked: pytest proves
    layer 1 on a hostile email and on every committed one; Playwright (1.66.0, in CI) proves the
    sandbox and the CSP each on their own with a body nh3 never cleaned, after a control run shows
    the same body runs and loads with both off. Found on the way: a CSP alone does not stop a
    meta refresh from taking the frame to the phishing page; the sandbox does.
17. [x] **Reasons and IOC panels.** Done 2026-12-30 (D-154): between the email's header and its
    body, in order: a score bar (one segment per fired rule, as wide as its weight, scaled down
    when the weights add up past 100, so 40 of 120 takes a third of the bar, with the
    bands from `ui/data/bands.json` marked, then the sum), an evidence grid with a cell per area
    (sender, links, attachments, authentication), each holding the rules that fired there with
    their sentence, weight and ATT&CK technique linked to MITRE, a summary and closed Details,
    and the indicators to block as a table with Copy on each and Copy all. The Links details list
    every link target, defanged, for the keyboard (the PR #16 review finding). Checked: Vitest
    renders the panels for all 54 emails and finds every rule once in its area, every weight,
    indicator, link and file, that the segments add up to the score, that each score is the
    capped sum and each label follows the bands; Playwright copies by keyboard and reads the
    clipboard (the defanged value, and one line per indicator for Copy all), and opens an area's
    Details with Enter.
18. [x] **Read-only demo.** Done 2026-12-30 (D-155): `next build` writes a static export
    (`output: "export"`; Cache Components and partial prefetching off, as an export needs), one
    page per committed email and nothing else, so an unknown email id is a real 404 and no
    server runs. `ui/headers.json` holds the page headers; `ui/scripts/serve-static.mjs` serves
    the export as a static host does, for Playwright and a local look. It goes online at task 20.
    Checked: Playwright opens the list and all 54 emails with every other host stubbed and finds
    no request off the origin and no CSP violation; finds no form but the in-browser search, no
    file field, and 405 for POST, PUT and DELETE; gets 404 for an unknown email id and any other
    missing address; reads the headers on pages, data and the 404. Found on the way: a srcdoc
    frame inherits the page's CSP, whose `default-src 'none'` also covers `frame-src`, so the
    page CSP stops the meta refresh that the frame's own CSP lets through; the sandbox tests now
    strip the page CSP to keep each layer on its own, and a layer 4 test proves the page CSP.
    Open for task 19 (both decided there, D-156): the page CSP allowed `'unsafe-inline'`
    scripts, because Next.js writes inline scripts that differ per page; and `next/font/google`
    fetches the fonts from Google while building (the built demo loads them from itself).

## Publish

19. [x] `security-protocols` audit into `tasks/security-audit.md`, `legal-compliance` pass.
    Done (D-156): 44 controls, two FAILs fixed in the task. "UI" is now a required check, and
    each page's CSP lists its own inline script hashes (`ui/scripts/csp.mjs`), so no page allows
    `'unsafe-inline'` scripts and the email frame inherits that. HSTS added to `headers.json`.
    The legal pass (`tasks/legal-audit.md`, Nigeria first) leaves A.1, A.4, A.6 and A.7 for
    task 20: a privacy note naming the host, a contact link and one publisher name. Kept: the
    build-time Google fonts fetch and the real names in Sublime's samples, credited to Sublime.
    Checked: pytest, Vitest (with `tests/csp.test.ts`), and Playwright on a fresh build, where
    every page opens with no CSP violation and the layer 4 test shows an email's script does
    not run under the page CSP alone.
20. [ ] Case study in cybersecurity-portfolio, lab page on lawaloyinlola.com, repository public.
    The repository has been public since 2026-12-09 (D-134). In parts (D-157):
    - [x] Hosting: Vercel at `litir.lawaloyinlola.com`; `ui/scripts/vercel-output.mjs` writes
      the headers, each page's own CSP included, into Vercel's Build Output.
    - [x] Footer (publisher Lawal Oyinlola, Sublime credit and licence, Privacy, Contact) and
      `/privacy`; `tasks/legal-audit.md` A.1, A.4 and A.7, and a checklist for a later switch
      to IAM LAWAL LTD.
    - [x] The PR #19 review fixes: CSS backslash escapes, the Sublime MIT notice in the export,
      the real-names row and control 5's wording.
    - [x] Deploy: Lawal imported the repo into Vercel (root directory `ui`), added the `litir`
      CNAME at Namecheap and sent the contact test (A.6), 31 December 2026. Live: every page's
      headers and its own CSP, HTTP to HTTPS (308), HSTS, `/privacy` 200, 405 for writes, no
      request off the origin and a window-height frame on the list, `/privacy` and 8 emails.
    - [ ] Live fixes (branch `task-20-live`): the app's 404 page for a missing address, and
      each page's CSP with a slash on the end (PR #21). Preview behind Vercel's login checked
      on PR #21 (control 28 PASS). After merge, check both fixes live.
    - [ ] Lab page on lawaloyinlola.com and case study in cybersecurity-portfolio.
