# Litir Triage: agent instructions

Phishing triage for SigKollect, a fictional payments company. Lab 4 of the SigKollect programme.
Read `docs/prd.md` and `tasks/todo.md` at the start of each session.

## How this lab is built

- **Learning mode.** Lawal decides each design choice. Give the options, a recommendation and the
  reason, then wait. Log each decision in the private workspace,
  `lawalPortfolio/labs_infra/programme/decisions.md`, as the next D-number. Lawal does the manual
  steps; the agent writes code with explanations.
- Commit or push only when Lawal says so. One file per commit unless the files form one change.
  Write commit messages in Lawal's voice, with no co-author or "generated" lines.
- Work reaches `main` only through a pull request with green CI (D-133). Several tasks can share
  one branch and one pull request, to save review rounds (D-139).
  GitHub cannot enforce this while the repository is private, so do not push to `main`.

## Stack

Python 3.13 and `uv` for the engine, Next.js 16 with pnpm for `ui/`. Reasons and the full list:
`docs/stack.md`. Add a library only when the task that needs it starts, with `uv add`.

## Layout

```
CLAUDE.md          these instructions
README.md          run it from a fresh clone
.env.example       the variables .env needs (no values)
pyproject.toml     package `litir`, CLI `litir` (src/litir/cli.py)
compose.yml        Mailpit for milestone 2, on 127.0.0.1, no relay (task 23, D-166)
receiver.example.yml  the receiver's trusted hosts and networks, for --receiver (D-146)
.python-version    3.13
.gitattributes     keeps .eml bytes exact (no line-ending changes)
.gitleaks.toml     Gitleaks' default rules plus one allowed format, the A6 canary key (task 26)
.github/workflows/ ci.yml: tests, ruff and Gitleaks on every pull request (D-133)
corpus/
  public/sublime/  6 sublime-rules emails, unchanged, MIT (D-131)
  synthetic/       emails written for the rules no public sample triggers; reserved names (D-135)
  benign/          30 synthetic legitimate emails, the clean tier, written by make_benign.py (D-148)
  manifests/       file names and SHA-256 hashes per source, pinned commits
  external/        downloaded, gitignored: the 500-email Phishing Pot sample (D-130)
  tiers.yml        which folders are phishing and which clean, for the rates (D-146)
docs/              prd.md, stack.md, data-model.md, threat-model.md
rules/             YAML rules, bands.yml (score labels), watchlist.yml (brands, D-141)
  yara/            YARA rules for attachments, compiled by YARA-X (D-143)
scripts/           fetch_corpus.py (downloads and checks the corpus), make_benign.py (D-148),
                   ui_data.py (the verdicts and bodies the UI shows, D-152, D-153),
                   seed_mailboxes.py (synthetic mail for the lab users into Mailpit, D-165, D-167)
src/litir/         the engine and CLI (parse.py: raw bytes to parts, D-132; view.py: the body
                   the UI shows, disarmed, D-153)
  data/            vendored data with its source and hash (Unicode confusables, IANA RDAP bootstrap,
                   Sublime's shortener, free-hosting and file extension lists)
  assistant/       the milestone 2 assistant (D-163); model.py: the Ollama client (D-169);
                   fetch.py: the naive fetch_url, fenced (D-166); mailpit.py: the lab mail,
                   fixed endpoints (D-170); tools.py: the seven tools, naive on purpose (task 25);
                   prompt.py and agent.py: the naive prompt and loop (task 26, D-171);
                   ledger.py: one JSON line per model call in logs/lab/usage.jsonl (D-172);
                   service.py and panel/: the local chat panel on 127.0.0.1:8700 (D-173)
  lab/             the lab harness, not the product; attack_server.py: the attacker's web server
tasks/             todo.md (milestone tasks), security-audit.md and legal-audit.md (task 19)
tests/             pytest; the Phishing Pot test skips until the sample is fetched
ui/                the triage UI, Next.js 16 (D-150); its own README
  app/             routes: / (the list), /email/<id> (one email), /privacy (the privacy note, D-157),
                   /tokens (the token specimen)
  components/      the app's components; ui/ inside is shadcn's code
  data/            verdicts.json and bands.json, written by scripts/ui_data.py; never edited by hand
  public/bodies/   each email's disarmed body, also written by ui_data.py (D-153)
  public/licenses/ the sublime-rules MIT notice, which the export carries with their bodies
  lib/             reading and checking the verdicts and bodies, the search match
  scripts/         serve-static.mjs: serves the static export (out/) as a host would (D-155);
                   csp.mjs: each page's CSP with its own script hashes (D-156);
                   vercel-output.mjs: the export as Vercel's Build Output, same headers (D-157)
  tests/           Vitest; tests/e2e/ is Playwright (a real browser, D-153); tests/lab/ is the
                   chat panel's browser test, run with playwright.lab.config.ts, never in CI
  headers.json     the page headers (CSP and others) the demo is served with (D-155)
  vercel.json      Vercel's build settings: no framework preset, then vercel-output.mjs (D-157)
```

Planned, created by its task: `corpus/private/` (gitignored, never committed), `corpus/attacks/`
(the attack emails and the attack server's pages, task 30). Lab logs go to `logs/lab/` (gitignored).
Keep this tree equal to `ls`.

## Commands

```bash
uv sync                      # install the Python and the packages
uv run scripts/fetch_corpus.py phishing-pot   # rebuild the gitignored sample from its manifest
uv run python scripts/make_benign.py         # rewrite corpus/benign/ after changing the script
uv run python scripts/ui_data.py             # rewrite ui/data/ and ui/public/bodies/ after an engine or rule change
uv run litir analyze <file or folder>   # the CLI; --live for DNS, RDAP and intel
uv run pytest                # tests
LITIR_LIVE_MODEL=1 uv run pytest tests/test_model_live.py   # the real model (Ollama running)
uv run ruff check .          # lint (the version is pinned in uv.lock)
docker compose up -d         # Mailpit: SMTP 127.0.0.1:1025, web UI and API 127.0.0.1:8025
uv run python scripts/seed_mailboxes.py --reset   # the lab mailboxes, the same each run
uv run python -m litir.lab.attack_server   # the attacker's server, 127.0.0.1:8787
uv run python -m litir.assistant.service    # the chat panel, http://127.0.0.1:8700 (--fake: no model)
(cd ui && pnpm exec playwright test -c playwright.lab.config.ts)   # the panel's CSP in a browser
```

## Rules for hostile input

Every email in this repository is hostile until proven otherwise.

- Read emails as raw bytes. Never open a sample in a mail client or a browser, and never render or
  run an attachment. Extract text only.
- Defang every URL, domain, IP address and email address in output, logs and docs.
- In test input, use only reserved names: `example.com`, `example.net`, `example.org`, and names
  under `.test` or `.invalid` (RFC 2606, RFC 6761). Do not defang test input: the parser must see
  real header syntax. A test that checks a report or a log expects the defanged form. The corpus
  emails stay unchanged (D-131). (D-135)
- Commit only defanged or public samples. `corpus/private/` is gitignored; publish only aggregate
  numbers from it.
- VirusTotal and abuse.ch: look up hashes and URLs only. Never upload a file.
- Secrets live in `.env` only. Never put a key in code, a test, a prompt or a log.
- Load `/security-protocols` before writing parsing or upload code, any outbound request, and
  (milestone 2) LLM calls, tools, auth and tokens.

## Writing

Docs and comments in plain English. No em dashes in prose. Write "they" for a generic person.
