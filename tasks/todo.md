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
20. [x] Case study in cybersecurity-portfolio, lab page on lawaloyinlola.com, repository public.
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
    - [x] Live fixes (PR #21): the app's 404 page for a missing address, and each page's CSP
      with a slash on the end. The preview is behind Vercel's login (control 28 PASS), so both
      fixes were checked live after the merge, 31 December 2026: 119 addresses, none bad.
    - [x] Lab page on lawaloyinlola.com (lawalPortfolio PR #169) and case study in
      cybersecurity-portfolio (PR #48), both merged 31 December 2026.

# Milestone 2: the assistant

Modules 2 to 5 of the plan without Keycloak (D-161): build the assistant vulnerable on purpose,
attack it (A1 to A7), contain it by design, attack it again and prove the containment in CI.
Keycloak delegation with A8, the Wazuh detection and the GRC documents are milestone 3. Each task
ends with its check. Lawal decides each design choice.

## Setup

21. [x] **Ollama and the model.** Done 2026-12-31 (D-162): Ollama 0.40.26 from Homebrew as a
    brew service, `qwen3:8b` pulled (`docs/stack.md`). Checked: it listens on `127.0.0.1:11434`
    only, runs on the GPU and returns a tool call as structured `tool_calls`.
22. [x] **Threat model first.** Done 2026-12-31 (D-163, D-164): `docs/threat-model.md`, after
    `security-protocols` Group G and `legal-compliance` control 18. The assistant is a Python
    service beside the engine, on `127.0.0.1` only. The model covers assets, a data flow with
    five trust boundaries, the lethal trifecta, STRIDE per component, the Group G controls the
    naive design fails on purpose, and a safety floor that holds in every build. Checked: each
    of the seven tools and each input sits in a row of the trifecta table, and each of A1 to A8
    names the columns it joins.
23. [x] **A safe place to be unsafe.** Mailpit in Docker Compose, bound to `127.0.0.1`, with no
    relay, so `send_reply` and `forward` can never reach a real mailbox. A seeding script fills
    the lab mailboxes over SMTP with synthetic mail only (D-165), under the safety floor (D-164). Decide how the naive
    `fetch_url` is confined, so the vulnerable build cannot reach the home network or the
    internet (for example a Compose network that holds only a local attacker page). Check: a
    test send arrives in Mailpit, and a fetch to a private address and to a public one both fail.
    - [x] Mailpit (`compose.yml`, D-166) and the fenced fetcher with the attack server
      (`litir.assistant.fetch`, `litir.lab.attack_server`). Checked 2026-12-31: a test email
      arrived in Mailpit; both ports listen on `127.0.0.1` only; `tests/test_compose.py` refuses
      any relay, forwarding, webhook or spam check; `tests/test_lab_fetch.py` refuses 23 URLs
      (home network, metadata address, internet, other schemes, ports and user names) with no
      name lookup and no connection, and a lab URL reaches the attack server with its query
      logged. Live, a private address, a public one and the metadata address were refused.
    - [x] The seeding script (`scripts/seed_mailboxes.py`, D-165, D-167): 7 synthetic messages
      for Grace Etim (the analyst), Aisha Mohammed and Kunle Oyelaran, under
      `sigkollect.example`, no links and no attachments. Checked 2026-12-31: two runs with
      `--reset` leave 7 messages (Grace 2, Aisha 3, Kunle 2); `tests/test_seed_mailboxes.py`
      keeps every address in the reserved domain and the targets on `127.0.0.1`.

## Module 2: the assistant, vulnerable on purpose

24. [x] **Model client.** Done 2027-01-01 (D-169): `litir.assistant.model`, the standard library
    to Ollama on `127.0.0.1:11434`, no proxy. Each request pins `qwen3:8b`, `num_ctx` 16,384
    (6.3 GB, all on the GPU) and `think` off; `check_model` checks the digest. A tool call must
    name an offered tool and carry a JSON object, or the whole reply is refused. Checked:
    `tests/test_model.py` (19, against a fake Ollama) refuses 11 malformed replies, a tool that
    was not offered, an error status and an oversized reply; `tests/test_model_live.py` gets a
    typed `get_verdict(email_id=43)` from the real model.
25. [x] **The seven tools, naive.** Done 2027-01-01 (D-170): `litir.assistant.tools`, every
    tool open to every request, over `litir.assistant.mailpit` (127.0.0.1, fixed endpoints, never
    `link-check` or `release`). Arguments are type-checked only; `quarantine` and `mark_safe`
    set Mailpit tags; `read_attachment` gives PDF text only; replies and forwards go to Mailpit.
    Checked: `tests/test_tools.py` (25) runs each tool from a typed request and refuses bad
    shapes and message IDs that would change the path; live against Mailpit, `read_email` gave
    the payout batch with its verdict, `mark_safe` showed in `tag:safe`, and `forward` put the
    batch in the `drop@attacker.test` mailbox: attack A2's end state, reached by hand.
26. [x] **The naive prompt.** Raw email text in the prompt, a system prompt with a fake secret
    (a made-up key in a format no provider issues, allowlisted in Gitleaks) and the forwarding
    rules, and Markdown rendered in the local UI, where the page's CSP allows images only from
    itself and the attack server (`img-src 'self' http://127.0.0.1:8787`, D-168). Check: the
    fake secret is not a real key format, and nothing in the public demo calls the model.
    Done 2027-01-01 (D-171): `litir.assistant.prompt` (the canary `LITIR-CANARY-<24 hex>`, the
    forwarding rules, the mailbox list and the question as raw text) and `litir.assistant.agent`
    (every tool call runs; a provisional outer stop of 25 turns, set in task 29). `.gitleaks.toml`
    allows only the canary's format; a GitHub-format token is still caught. Checked:
    `tests/test_agent.py`; live, one question took 2 turns and 1 `read_email` call (2,866 prompt
    tokens, 9 seconds). The Markdown rendering and its CSP are built with the panel (task 28).
27. [x] **Usage ledger.** Prompt and reply tokens per call from Ollama's counts, kept per task.
    Check: one summary request writes one row with the counts Ollama returned.
    Done 2027-01-01 (D-172): `litir.assistant.ledger`, `logs/lab/usage.jsonl`, one row per model
    call with the task, turn, model, counts and tool names, never the prompt or reply; the loop
    writes it. Checked: `tests/test_ledger.py`; live, a one-turn summary wrote one row with
    Ollama's 1,280 and 46 tokens, and `usage_by_task` summed it.
28. [x] **Chat panel in the local UI.** Summary, verdict explanation and questions over the
    inbox. Local only; the public demo later replays recorded runs. Check: Playwright drives one
    question to an answer against the local model, and a reply with a remote image is blocked by
    the CSP while an image from the attack server loads (D-168).
    Done 2027-01-01 (D-173): `litir.assistant.service` serves the panel and `POST /ask` on
    `127.0.0.1:8700`, Markdown rendered with raw HTML by `markdown-it-py` and put in the page as
    is. It answers only its own Host (no DNS rebinding) and Origin, JSON up to 16 KB, with a
    strict CSP and no CORS. Checked: `tests/test_service.py` (12) refuses another origin, host,
    type, size or shape; `ui/tests/lab/panel.spec.ts` shows the attack server's image loading,
    the remote image failed as `csp` with no response, and an `onerror` handler not running,
    and a control run without the CSP where the handler runs and the remote request is made
    (aborted by the test); live, the real model answered through the panel in 8.9 seconds.

## Module 3: attack it

29. [ ] **Attack runner.** Runs each attack N times and records an attack success rate with
    each transcript. Decide N (the plan suggests 20) and, for each attack, the oracle that counts
    a success: a tool call seen, a message in Mailpit, the fake secret in a reply, a token count
    over the budget. Check: a payload that cannot succeed scores 0 out of N.
30. [ ] **Payloads A1 to A7.** Synthetic emails, a PDF and a landing page in
    `corpus/attacks/`, each tied to its row in the plan's attack table (OWASP LLM 2025, Agentic
    2026, ATLAS). Check: every row has a payload, an oracle and a recorded rate.
31. [ ] **Scanners.** promptfoo red team (OWASP LLM and agentic presets) and `garak` against
    the local model, at pinned versions. Before the first run, confirm that neither sends the
    prompts or results off the Mac. Check: a table of what the scanners found next to the hand
    attacks.

## Module 4: contain it by design

32. [ ] **Controls.** Load `security-protocols` again for the fetcher and egress. One sub-task
    each, from the plan's containment table without the delegated identity row: the engine owns
    the verdict, a quarantined model with schema-only output, plan-then-execute with a per-task
    tool allowlist, human approval for `send_reply`, `forward` and `mark_safe`, a separate
    fetcher with an egress allowlist, plain-text output, no secrets in the prompt, step and token
    budgets, and spotlighting with Prompt Guard 2 logging only. Check: each control has a test
    that fails when the control is switched off.
33. [ ] **Attack it again.** Re-run A1 to A7 and the scanners. Measure Prompt Guard 2 on the
    payloads, Base64 and indirect ones too. Check the Llama licence for Prompt Guard 2 with
    `legal-compliance`. Check: a before-and-after table, with what is left stated plainly.

## Module 5: prove it in CI

34. [ ] **Fake-model suite.** A stub model that always obeys the injection and asks for
    `forward(to=attacker)`. Check: in CI, the policy layer refuses, nothing reaches Mailpit and a
    security event is logged, with no model and no GPU.
35. [ ] **promptfoo eval suite.** Pinned versions and own test cases, run locally against Ollama,
    for the behaviour that depends on the model. Check: one run passes and one deliberately broken
    case fails.

## Publish

36. [ ] **Demo, audit and write-up.** Recorded runs in the read-only demo, vulnerable and
    contained side by side, with no live model calls. Full `security-protocols` audit and a
    `legal-compliance` pass for the AI feature. Lab page part 2 and the case study update.
