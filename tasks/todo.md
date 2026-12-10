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
7. [ ] **Sender signals.** From, Reply-To and Return-Path mismatches, display-name impersonation,
   lookalike domains, domain age. Raw 8-bit headers reach the signals as surrogate escapes; `signals.py` decodes
   them for the From domain, and every new header field must do the same. Domains convert with IDNA2008 first: Python's
   `encodings.idna` is IDNA2003, so `faß` becomes `fass`, not the IDNA2008 `xn--fa-hia` (RFC 8616
   section 6); fixed with the `idna` package (Lawal, 2026-12-10). Done so far (D-141): mismatches,
   display-name impersonation and lookalikes, five rules, `rules/watchlist.yml`. Left: domain age
   over RDAP, off unless the CLI turns it on. Check: `paypa1[.]com` and a punycode homoglyph are both caught.
8. [ ] **URLs.** Extract from text and HTML, compare link text with `href`, flag shorteners and free
   hosting, defang everywhere, including the free-text verdict fields (`docs/data-model.md`). Check: no output path prints an un-defanged URL.
9. [ ] **Attachments.** Hash, real type, double extensions and right-to-left override, macros,
   YARA, PDF text. Check: a `.pdf.exe` and a macro document are both flagged.
10. [ ] **Threat intel.** VirusTotal and URLhaus lookups with a cache and rate limits. Check: a
    second run makes no network calls.
11. [ ] **CLI.** `litir analyze <file or folder>`. Check: the README commands work from a fresh
    clone. The CLI passes `rules/watchlist.yml` to `extract` and `sender_signals`, and the receiver's
    `trusted_hosts` and `trusted_networks` to `check_auth`:
    without the networks, an internal relay on a public address is read as the entry hop.
12. [ ] **Benign set.** About 30 synthetic legitimate emails. Check: the false-positive rate is
    measured and written down.
13. [ ] **CI.** Started 2026-12-09 (D-133): pytest, ruff and Gitleaks run on every pull request.
    On 2026-12-10 a ruleset made "Tests and lint" and "Secret scan" required on `main` (D-136).
    Left: Semgrep and Trivy. Check: a planted fake key fails the run.

## UI

14. [ ] **Design tokens and primitives.** Check: one screen built from tokens only.
15. [ ] **Triage list.** Check: verdict badges match the JSON.
16. [ ] **Sandboxed email view.** `iframe sandbox` without `allow-scripts` or `allow-same-origin`,
    remote images blocked, its own CSP. Check: a test email that tries to run a script and load a
    remote image does neither.
17. [ ] **Reasons and IOC panels.** Check: copy gives the defanged value.
18. [ ] **Read-only demo.** Static build with the public corpus. Check: no upload route and no
    outbound lookups in the build.

## Publish

19. [ ] `security-protocols` audit into `tasks/security-audit.md`, `legal-compliance` pass.
20. [ ] Case study in cybersecurity-portfolio, lab page on lawaloyinlola.com, repository public.
