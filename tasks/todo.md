# Milestone 1: the analyzer

Order: engine first, then the UI (D-125). Each task ends with its check. Lawal decides each design
choice; the agent explains the options and logs the decision.

## Engine

1. [ ] **By hand first (Lawal).** In Gmail, open one legitimate email, choose Show original, and
   read `Received` (bottom up), `Authentication-Results`, `Return-Path` and `Reply-To`. Check: say
   which server added the first `Received` line you trust, and why.
2. [ ] **Public corpus.** Copy the sample emails from `sublime-rules` at a pinned commit into
   `corpus/public/sublime/`, with `SOURCE.md` (repository, commit, licence). Check whether the
   phishing simulation lab's GoPhish emails still exist (D-128). Check: a script counts the files
   and finds no live, un-defanged URL outside the `.eml` files themselves.
3. [ ] **Parser.** `litir.parse` reads raw bytes with `policy.default` and returns headers, text and
   HTML parts, and attachments. Check: tests on three corpus emails, including one with a
   malformed header.
4. [ ] **Verdict models.** Pydantic models from `docs/data-model.md`. Check: a test round-trips one
   verdict through JSON.
5. [ ] **Rules format.** Settle the YAML condition format and write the rule loader and the first
   rule. Check: a rule test fires on its positive email and stays quiet on its negative one.
6. [ ] **Authentication.** SPF, DKIM, DMARC and ARC, plus the receiver's own header. Check: a test
   email whose body was changed after signing fails DKIM.
7. [ ] **Sender signals.** From, Reply-To and Return-Path mismatches, display-name impersonation,
   lookalike domains, domain age. Check: `paypa1.com` and a punycode homoglyph are both caught.
8. [ ] **URLs.** Extract from text and HTML, compare link text with `href`, flag shorteners and free
   hosting, defang everywhere. Check: no output path prints an un-defanged URL.
9. [ ] **Attachments.** Hash, real type, double extensions and right-to-left override, macros,
   YARA, PDF text. Check: a `.pdf.exe` and a macro document are both flagged.
10. [ ] **Threat intel.** VirusTotal and URLhaus lookups with a cache and rate limits. Check: a
    second run makes no network calls.
11. [ ] **CLI.** `litir analyze <file or folder>`. Check: the README commands work from a fresh
    clone.
12. [ ] **Benign set.** About 30 synthetic legitimate emails. Check: the false-positive rate is
    measured and written down.
13. [ ] **CI.** GitHub Actions: pytest, ruff, Gitleaks, Semgrep, Trivy. Check: a planted fake key
    fails the run.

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
