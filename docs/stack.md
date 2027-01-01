# Stack

Each choice has its reason. Exact versions live in `uv.lock` and `ui/pnpm-lock.yaml`; a library is
added only when the task that needs it starts. Change a choice here first, then in the code.

## Engine and CLI (milestone 1)

| Layer | Choice | Why |
| --- | --- | --- |
| Language | Python 3.13, pinned in `.python-version` (D-127) | Python has the strongest email, DKIM and file-analysis libraries |
| Packages and runs | `uv` with `uv.lock` (D-127) | One tool installs the Python and the packages and makes the build repeatable |
| Parsing | Standard library `email` with `policy.default`, on raw bytes | A pasted body loses the headers the checks need |
| Command line | Standard library `argparse`: `litir analyze <file or folder>`, offline unless `--live` (D-146) | One command and a few flags need no framework; nothing leaves the machine by default |
| Data models | Pydantic v2 | The `Verdict` schema validates output and, in milestone 2, becomes the model's structured-output schema |
| Email authentication | `dkimpy` (DKIM, ARC), `pyspf` (SPF), DMARC written in `src/litir/auth.py` on `dnspython` and `publicsuffixlist` (D-140) | DKIM and ARC verify from the message; SPF needs the IP that connected at the trusted receiving boundary: the first hop, walking down from the top, whose address is outside the receiver's own networks (an internal relay is skipped). Not `authheaders`: it brings `publicsuffix2`, whose suffix list stopped in 2019, and DMARC alignment depends on that list |
| Domains and URLs | `idna` (IDNA2008 with UTS #46), `publicsuffixlist`, `selectolax` (Lexbor, a WHATWG HTML parser, for links in HTML bodies; D-142), Sublime Security's shortener and free-hosting lists (MIT, vendored in `src/litir/data/` with their hashes; D-142), RDAP over the standard library's `urllib` (no redirects, a 5-second deadline, a 1 MB cap; IANA's bootstrap file vendored; D-141), Unicode's `confusables.txt` (UTS #39, version 18.0.0, vendored in `src/litir/data/` with its hash), `rapidfuzz` | Python's own `idna` codec is IDNA2003 and turns `faß` into `fass`, a different domain; RDAP has replaced WHOIS; lookalike checks need both edit distance and homoglyphs; a parser that reads broken HTML as a browser does finds the links the reader sees, and the standard library's `html.parser` does not follow the standard |
| Attachments | `puremagic` (pure Python, no system library), `oletools` (olevba), `yara-x` (VirusTotal's successor to YARA), `pypdf` (in a child process, killed at its deadline), the standard library's `zipfile`; Sublime Security's extension lists, vendored (D-143) | Real type from the bytes, macro scan, signatures, PDF text and the names inside a ZIP, all in memory and without rendering |
| Rules | YAML files in `rules/`, modelled on `sublime-rules` (MIT) | Rules are data that can be reviewed and tested; every verdict names the rules that fired |
| Threat intel | VirusTotal API v3 and URLhaus (abuse.ch) over the standard library's `urllib`, through the same fenced path as RDAP (`net.py`); answers cached for 24 hours in a `sqlite3` file in the user's cache folder (D-145) | Free tiers with rate limits (VirusTotal: 4 a minute, 500 a day); lookups only, never uploads; no new package |
| Tests | `pytest` | Each rule has an email that fires it |
| CI | GitHub Actions, actions pinned to commit SHAs (D-133); Gitleaks, Semgrep and Trivy installed at pinned versions and checked against SHA-256 hashes (D-149) | Tests, ruff, a Gitleaks history scan, Semgrep (`p/python`, `p/owasp-top-ten`) and Trivy (every lockfile, dev dependencies too) on every pull request; any Semgrep result or a fixable HIGH or CRITICAL blocks |
| Lint | `ruff`, pinned in `uv.lock` | One fast tool for lint and format; CI runs the same version |
| Data for the UI | Static JSON written by the CLI (D-150) | One path for local use and the static demo; no server. FastAPI is not needed in milestone 1 |

## Triage UI (milestone 1, after the engine)

| Layer | Choice | Why |
| --- | --- | --- |
| Framework | Next.js 16, the same major as lawaloyinlola.com, with TypeScript | One framework across the portfolio; read `ui/node_modules/next/dist/docs/` before writing code |
| Styling | Tailwind CSS 4 with design tokens set before the first component | Tokens first keep every component consistent |
| Packages | pnpm, as on the site | Same lockfile habits everywhere |
| Components | shadcn/ui on Radix (D-150), its code in `ui/components/ui` | Accessible behaviour from Radix; the code is ours to trim |
| Tests | Vitest for code on its own; Playwright 1.66.0 with its Chromium for the browser (D-150, D-153) | A real browser is the only way to prove what a sandboxed frame does. CI installs Chromium with `playwright install --with-deps chromium`, the build matching the pinned package |
| Email view | The body cleaned at build by nh3 0.3.8 (Python bindings for ammonia, MIT), shown in an iframe with an empty `sandbox` and its own CSP (D-153) | Three layers, each tested alone: nh3 by pytest, the sandbox and the CSP by Playwright |
| Demo hosting | Vercel, static data only | The read-only demo needs no server and no secrets |

## Milestone 2: the assistant (D-161)

| Layer | Choice | Why |
| --- | --- | --- |
| Model runtime | Ollama 0.40.26 from the Homebrew formula, run as a brew service, native on macOS (D-162) | Docker on a Mac has no GPU. The version is upgraded on purpose, not by the app itself. It listens on `127.0.0.1:11434` only; do not set `OLLAMA_HOST` |
| Model client | Standard library `http.client` to `127.0.0.1:11434`, no proxy (`litir.assistant.model`, D-169) | No new dependency; the step from the model's `tool_calls` to a typed request is ours to test, attack and fix. Each request pins the model, `num_ctx` 16,384 (6.3 GB on the GPU) and `think` off; the model is checked by digest |
| Assistant service and panel | Standard library `http.server` on `127.0.0.1:8700` (`litir.assistant.service`, D-173); `markdown-it-py` 4.4.0 (MIT, executablebooks; brings `mdurl` 0.1.2, MIT) renders replies with raw HTML allowed, the naive part | Never in the public demo. The panel's CSP allows scripts and styles from itself and images from itself and the attack server only (D-168); it answers only its own Host and Origin |
| Lab mail | Mailpit 1.35.1 in Docker Compose, pinned by digest (task 23, D-165) | Holds the lab mailboxes and catches what the outward tools send. No relay, forwarding, webhook or spam check, and its version check is off; both ports on `127.0.0.1` |
| Attack server | Standard library `http.server` (`litir.lab.attack_server`), on `127.0.0.1:8787` (D-166) | Stands in for the attacker's hosts; its request log is the oracle for A4 and A5 |
| Model | `qwen3:8b` (digest `500a1f067a9f`, 8.2B parameters, Q4_K_M, 5.2 GB), pulled 31 December 2026 (D-2) | Tool calling and structured output, and it fits in 16 GB. `llama3.1:8b` is the second model (D-5); `qwen3:4b` is the low-memory fallback |

Checked on 31 December 2026: the port listens on `127.0.0.1` only, the model runs on the GPU and
returns a tool call as structured `tool_calls`. Ollama loads the model with a 4,096-token context
by default (the model takes up to 40,960), so the assistant sets `num_ctx` on each request.

Not installed yet, chosen when their task starts: promptfoo, garak and Llama Prompt
Guard 2. Keycloak (the lab 3 realm) and the Wazuh agent are milestone 3.

## Not applicable

- **Database:** none (PRD non-goal 4).
- **Auth:** none in milestone 1 (PRD non-goal 3).
- **Environments:** one, local. The demo is static and has no credentials.
- **Error tracking and analytics:** none. A local lab with no users has no errors to collect from
  others and no product decision for analytics to inform.
