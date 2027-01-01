# Security audit: milestone 1 (task 19)

The `security-protocols` audit of milestone 1, run 2026-12-30 on `main` at 8afb989 plus the
task 19 branch. One line per control: PASS, FAIL, OPEN (decided at task 20, when the demo
has a host) or N/A with the reason. Each PASS names the check that was run. A PASS says that
the check passed. It does not say that the system is secure.

## Scope

- **The engine and CLI** (`src/litir/`). They run on one laptop and read hostile email from
  files. With `--live`, they make DNS, RDAP, URLhaus and VirusTotal requests with the keys in
  `.env`.
- **The read-only demo** (`ui/`). A static export, with no server, no accounts, no database and
  no uploads (D-155). Since 31 December 2026 it is hosted on Vercel at
  `litir.lawaloyinlola.com` (task 20, D-157); controls 20, 21 and 27 were checked there.
- **The repository and CI.** The repository is public since 2026-12-09 (D-134).
- **Not in scope.** Milestone 2 (the assistant, Keycloak and Wazuh) does not exist yet. Groups
  G and C apply to it, and they must be audited again before it ships.

## Findings, most exploitable first

1. **Control 43, FAIL, fixed in task 19.** The `UI` job was not a required check. That job runs
   the Playwright tests for the sandbox, the frame CSP and the demo, so a PR that broke the
   email view could merge with every required check green. "UI" is now required (D-156).
2. **Control 20, FAIL, fixed in task 19.** The page CSP allowed `script-src 'unsafe-inline'`.
   Next.js writes inline scripts that differ on each page, and a static export cannot add a
   nonce. Now `ui/scripts/csp.mjs` hashes each page's inline scripts, and each page gets a CSP
   with `script-src 'self'` and those hashes only (D-156). The email frame inherits that list,
   so the page CSP now stops a script in the email too.
3. **Control 44, OPEN.** The agent's skills hold 1,570 URLs on 704 hosts. They were listed, but
   not each one checked.

## Results

### A. Secrets and keys

| # | Control | Result | Evidence |
| --- | --- | --- | --- |
| 1 | Hide API keys | PASS | `.env`, `.env.*` are gitignored and only `.env.example` (empty values) is tracked. `grep -rlE "sk_live\|sk_test\|-----BEGIN\|api[_-]?key\|x-apikey\|VT_\|URLHAUS" ui/out` found nothing. The UI reads no `process.env` and no `NEXT_PUBLIC_*`. Holders: the VirusTotal and abuse.ch keys are personal free-tier keys. Only Lawal holds them, in `.env` and `.env.local` on one laptop, and CI holds neither. |
| 2 | Purge Git secrets | PASS | `gitleaks git .`: no leaks in the full history (2.64 MB). CI runs gitleaks on every PR (job "Secret scan", pinned and hash-checked, D-149). |
| 3 | Public key client-side | N/A | There is no client key of any kind. The demo calls no API. |

### B. Data access

| # | Control | Result | Evidence |
| --- | --- | --- | --- |
| 4 | Row-level security | N/A | There is no database (PRD non-goal 4). The local intel cache is a SQLite file for one user (see 15). |
| 5 | Encrypt sensitive data | N/A | No private data is stored: nothing a user enters, no accounts, no keys outside `.env` and `.env.local` (see 1). The corpus does hold personal data, but only in samples that were published on purpose: the sublime-rules emails name two Sublime Security staff, and the Phishing Pot sample (local only, gitignored) holds what its publishers left in. They are kept as published, because the tests read their exact bytes, and encrypting public data protects nothing (the legal side is in `tasks/legal-audit.md`). The intel cache holds lookup results only, in a `0600` file in a `0700` folder (`intel.py`, `default_cache_path`). |
| 6 | Server-side auth | N/A | There is no server and no endpoint. A login arrives in milestone 2 (PRD non-goal 3). |
| 7 | Record access (IDOR) | N/A | There are no records per user. Every page is public by design. |
| 8 | Mass assignment | N/A | Nothing is written from a request. |

### C. Identity and sessions

| # | Control | Result | Evidence |
| --- | --- | --- | --- |
| 9 to 14 | Cookies, passwords, login limits, bots, JWT, OAuth | N/A | There are no accounts, no login and no session. The demo sets no cookie: there is no `Set-Cookie` header from `serve-static.mjs`, and there is no cookie code in `ui/`. Milestone 2 brings Keycloak, and these controls must be audited again then. |

### D. Input and output

| # | Control | Result | Evidence |
| --- | --- | --- | --- |
| 15 | Parameterize queries | PASS | The only SQL is the intel cache, and every query uses `?` parameters (`intel.py` lines 90 to 139). No query has string formatting. |
| 16 | Validate all input | PASS | The input is a hostile email file. The parser stops at 25 MB, 10 levels or 200 parts (`tests/test_parse.py`: `test_size_limit`, `test_depth_limit_keeps_headers_and_no_body`, `test_parts_limit`). The unpack limits hold for ZIP and Office files (`test_each_unpack_limit_holds_on_its_own`). The verdict models are strict with `extra="forbid"`. The UI checks the JSON at build (`checkVerdicts`, `checkBands`). |
| 17 | Escape user content | PASS | No `dangerouslySetInnerHTML`, `innerHTML` or `eval` in `ui/`. The one escape hatch is the email's `srcDoc`. That HTML is cleaned by nh3 at build (layer 1, `tests/test_view.py`), shown in an iframe with an empty `sandbox` (layer 2) and given its own CSP (layer 3). The page CSP is layer 4. Playwright proves layers 2 to 4 each on their own, with a body nh3 never cleaned (`tests/e2e/sandbox.spec.ts`). |
| 18 | Restrict file uploads | N/A | There are no uploads (PRD non-goal 2). `tests/e2e/demo.spec.ts` finds no file field and no form except the in-browser search on any page. The attachments of an email are read in memory and never written to disk. |
| 19 | Trim responses | PASS | There is no API. The files shipped are the pages, `bodies/<id>.json` (`html`, `text`, `remote_images`, `cut`) and the list rows (`Row`: only what the list shows). The indicators component gets the indicators only. All data is the public corpus, analysed offline. |

### E. Transport and supply chain

| # | Control | Result | Evidence |
| --- | --- | --- | --- |
| 20 | Security headers | PASS | `ui/headers.json`: CSP, HSTS (added in task 19), `nosniff`, `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, Permissions-Policy, COOP. `demo.spec.ts` reads each header on pages, data and the 404. No CORS header is sent, so other origins are refused. `script-src` is `'self'` plus the SHA-256 hash of each inline script on that page, added by `ui/scripts/csp.mjs` (finding 2, fixed). Checked: `demo.spec.ts` opens all 55 pages with no CSP violation, so every Next.js script matches its hash, and it finds no `'unsafe-inline'` in `script-src` on the list, an email and the 404; the layer 4 test in `sandbox.spec.ts` shows a script and an event handler in an email do not run under the page CSP alone; `tests/csp.test.ts` covers the hasher. For the host, `ui/scripts/vercel-output.mjs` writes the same headers, each page's CSP included, into Vercel's Build Output config (task 20, D-157; `tests/vercel-output.test.ts` checks that each page gets exactly its own CSP and any other path the 404 page's). Live, 31 December 2026 (`litir.lawaloyinlola.com`): every header in `headers.json` on `/`, `/privacy`, all 54 emails and a body JSON, and each page's CSP equals `pageCsp` of the HTML served, `/index.html` included. Found live and fixed in PR #21: a missing address got Vercel's own 404 page, not the app's, because the 404 route sat only in the `error` phase; and `/privacy/` (a slash on the end) got the page but the 404 page's CSP, which blocks its scripts. Both failed closed. Checked live after the merge (f496776), 31 December 2026: 119 addresses (every page, each with a slash on the end, `/index.html` and `/index.html/`, and four missing paths) each carry every header and a CSP that equals `pageCsp` of the body served; the missing paths answer 404 with the app's own 404 page and no `x-vercel-error`. A path with `//` gets Vercel's own 308 to the same path with one slash, on the same host. PUT, PATCH, DELETE and TRACE get 405 with `Allow: GET, HEAD`; Vercel answers OPTIONS itself with an empty 204 carrying the same `Allow` and headers, which takes nothing in. `style-src 'unsafe-inline'` is also set: the score bar uses style attributes and the email frame inherits the page policy. Its risk is CSS injection only, and it is recorded here, not fixed. |
| 21 | Force HTTPS | PASS | Vercel at `litir.lawaloyinlola.com` (D-157). Live, 31 December 2026: `curl -sI http://litir.lawaloyinlola.com/privacy` gives 308 to `https://litir.lawaloyinlola.com/privacy`, and the HTTPS response carries `strict-transport-security: max-age=63072000; includeSubDomains`. The certificate is Let's Encrypt, issued and renewed by Vercel, valid to 31 March 2027. |
| 22 | Scan dependencies | PASS | CI runs Trivy 0.77.0 (binary pinned by SHA-256, not trivy-action) on every PR and fails on any HIGH or CRITICAL with a fix. It runs Semgrep 1.189.0 (hash-pinned requirements) and fails on any result. One accepted Trivy finding is in `.trivyignore.yaml` with a reason, and it expires 2027-01-31. All actions are pinned by commit SHA. Last run read: PR #18, all five jobs green. |
| 23 | Vet packages | PASS | `uv.lock` and `ui/pnpm-lock.yaml` are committed. CI installs with `uv sync --locked` and `pnpm install --frozen-lockfile`. pnpm runs no install scripts unless they are allowed: `pnpm-workspace.yaml` names `sharp` and `unrs-resolver` as ignored. The lockfile was not changed in milestone 1's last PRs. `next/font/google` fetches the two fonts from Google while building, and the built demo serves them from itself; this build-time fetch is kept (D-156). |

### F. Request surface

| # | Control | Result | Evidence |
| --- | --- | --- | --- |
| 24 | CSRF | N/A | No cookies and no state-changing route. |
| 25 | Request size | N/A | No route takes a body. `serve-static.mjs` answers 405 to POST before it reads one: a 10 MB POST got 405. The host's limits apply at task 20. For the CLI the matching control is the 25 MB parse limit (16). |
| 26 | Rate limits | N/A | Static files only, with no expensive or paid route. The demo never calls VirusTotal or URLhaus (`demo.spec.ts`: no request off the origin on any page). Task 20 is done and the demo is live; the host's own limits were not checked, because a load test would test Vercel's edge and the demo has no route that costs money or calls an outside service (see "Not checked"). No follow-up unless a route that costs money is added. |
| 27 | Unintended surface | PASS | Against `serve-static.mjs` on `out/`: `.git/config`, `.env`, `.env.local`, `.DS_Store`, `package.json`, `../package.json`, `next.config.ts`, `swagger`, `graphql`, `admin` and an encoded `../` all return 404. `out/` has no `.map` and no dotfiles. No `Server` or `X-Powered-By` header. `/tokens` (the token specimen page) is public on purpose. Live, 31 December 2026: `.env`, `.git/config`, `package.json` and a missing `/_next/static` file give 404; `Server: Vercel` carries no version. |
| 28 | Non-production environments | PASS | Vercel builds a preview for each pull request. Checked on PR #21's preview, 31 December 2026: `/`, `/privacy/` and a missing path each answer 302 to `vercel.com/sso-api` (Vercel's login), not the demo, with `X-Robots-Tag: noindex`. The data is the same public corpus either way. |

### G. AI features

| # | Control | Result | Evidence |
| --- | --- | --- | --- |
| 29, 30 | Model output, AI cost | N/A | No model in milestone 1 (PRD non-goal 1). These are the core of milestone 2, and it must not ship without them. |

### H. Injection beyond SQL

| # | Control | Result | Evidence |
| --- | --- | --- | --- |
| 31 | Path traversal | PASS | `serve-static.mjs` decodes the path, refuses NUL, resolves it inside `out/` and checks the prefix. `%2e%2e/package.json`, `..%2fpackage.json` and `_next/static/../../../headers.json` got 404. The engine never writes a file named by an email: ZIP names are read and shown, never extracted. The CLI's path is the local user's own argument. |
| 32 | SSRF | PASS | `net.Fetcher` is the one path for outbound HTTP. Callers build every URL from a fixed base: IANA's RDAP bootstrap and the URLhaus and VirusTotal APIs. No email names a host. Redirects are refused, the body is capped at 1 MB and the deadline covers the whole exchange (`tests/test_rdap.py`: `test_a_redirect_an_error_or_a_huge_body_gives_none`, `test_the_fetcher_returns_any_status_and_never_follows_a_redirect`, `test_a_server_that_drips_bytes_hits_the_deadline`). No error text is returned or logged. DNS lookups for SPF, DKIM and DMARC go to the email's own domains, which those checks require. |
| 33 | Shell commands | PASS | The one `subprocess.run` is the PDF worker: `[sys.executable, "-I", "-m", "litir.pdf_worker"]`, a fixed list with no shell, and the PDF goes in on stdin (`attachments.py` line 302). No `os.system`, `Popen` or `shell=True` in `src/` or `scripts/`. |
| 34 | Deserialisation | PASS | No `pickle`, `marshal` or unsafe YAML. `safeyaml.py` loads with a subclass of `SafeLoader` that also refuses duplicate keys. Verdicts and bodies are JSON with a strict schema. |

### I. Operations

| # | Control | Result | Evidence |
| --- | --- | --- | --- |
| 35 | Audit trail | N/A | No accounts, roles or admin actions. Milestone 2 sends events to Wazuh. |
| 36 | Secrets out of logs | PASS | The CLI prints verdicts and file errors only. `net.py` returns `None` on any failure without logging, because error text can hold the request and its key. The oletools loggers are silenced. CI holds no secrets. |
| 37 | Backups | N/A | No data store. Git is the source, and the corpus rebuilds from its manifests (`fetch_corpus.py`, hashes in `corpus/manifests/`). |
| 38 | Monitoring | OPEN | Vercel renews the certificate itself. Not decided: an outside check of uptime and certificate expiry. For a static demo with no data, a failure costs a broken link, so this stays open and recorded rather than built. |
| 39 | Least privilege | PASS | The workflow token is `contents: read` for every job, with no job-level writes. CI has no secrets. The intel keys are free-tier and read-only (lookups, never uploads; `.env.example` says so). |
| 40 | Tenant isolation | N/A | Single-tenant, with no accounts. |
| 41 | Webhooks | N/A | None. |
| 42 | Payments | N/A | None. |
| 43 | Unbypassable gate | PASS | Ruleset 29180772 ("main: pull requests with green CI") is active, with `bypass_actors: []`. It requires a pull request, blocks deletion and non-fast-forward pushes, and requires "Tests and lint", "Secret scan", "SAST (Semgrep)", "Dependencies (Trivy)" and, since task 19, "UI" (finding 1, fixed). Each name matches a job, and the read-back after the change lists all five. `semgrep --config appsec-protocols.yml .github/workflows` found no script injection. Not run: a direct push to `main`, because if the rule were wrong it would land. The ruleset read-back stands in for it. |
| 44 | Agent installs | OPEN | `vet-agent-installs.sh` (appsec-protocols at 08ac0e8) found one MCP server, `rea`, a local binary, and no floating package launches. Its URL list holds 1,570 URLs on 704 hosts across the installed skills: mostly documentation and image links, not each checked for fetch-and-follow instructions. The ledger of vendored and pinned skills is in the agent's memory. |

## Not checked, and why

- The host's own rate limits (control 26): a load test would test Vercel's edge, not this
  demo, and the demo has no route that costs money or calls an outside service. Controls 20,
  21, 27 and 28 were checked against the real host on 31 December 2026 (see their rows).
- A direct push to `main` (control 43): see above.
- Each of the 704 skill hosts (control 44): this is a review of the developer machine, outside
  this repository's code. It is listed so it is not forgotten.
- Milestone 2's surface (an LLM, tools, Keycloak, Wazuh): it does not exist yet.
