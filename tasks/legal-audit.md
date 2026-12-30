# Legal pass: milestone 1 (task 19)

The `legal-compliance` pass of milestone 1, run 2026-12-30. One line per control: PASS, FAIL,
OPEN (decided at task 20, when the demo gets a host) or N/A with the reason. This is not legal
advice, and it does not say that the project is "compliant". It records what was checked,
against what.

## Jurisdiction (control 8)

| Question | Answer |
| --- | --- |
| Who publishes it, and where | Lawal Oyinlola, in Nigeria (the `LICENSE` copyright). The images credit IAM LAWAL LTD, which is CAC-registered in Nigeria. Either way the publisher is in Nigeria, so the Nigeria Data Protection Act 2023 is the law to check first. |
| Where users are | Anyone on the web. The intended readers are hiring managers and learners, in Nigeria, the EU, the UK, the US and elsewhere. |
| B2C or B2B | Neither. It is a free portfolio demo with no accounts, no transactions and no sign-up. |
| Distribution | The web only: a static site, plus a public GitHub repository. |

Because the demo collects no data, offers nothing for sale and tracks no one, most rules below
have nothing to attach to. One open question is not answered here: the GDPR reaches a non-EU
publisher when it offers goods or services to people in the EU or monitors their behaviour
(Article 3(2)). On my reading, a demo that collects nothing does neither, but that reading has
not been checked by a lawyer. It matters only if the demo starts to collect something.

## Results

| # | Control | Result | Evidence |
| --- | --- | --- | --- |
| A.1 | Privacy policy | OPEN | The app collects nothing (A.3). The host will log each request's IP address and user agent, so at task 20 the demo needs a short privacy note: what the host logs, for how long, and that the app sets no cookie. lawaloyinlola.com has no privacy page today (no `privacy` route in its `src/app`). |
| A.2 | Terms | N/A | No accounts to suspend and no service to limit. The code and docs are MIT (`LICENSE`), which already disclaims warranty. A one-line note on the demo (a fictional company; real phishing samples, defanged and shown read-only; as-is) does the remaining work. Recommended at task 20. |
| A.3 | Data collected | PASS | None by the app. No cookie: no `Set-Cookie` header, and no cookie code in `ui/`. No analytics, no error tracker and no external font or script at runtime (`demo.spec.ts`: no request off the origin on any page). `sessionStorage` keeps the list's scroll position in the visitor's own browser; it is never sent. |
| A.4 | Processors | OPEN | None now. At task 20 the host is the one processor (its request logs). Name it in the privacy note. |
| A.5 | Deletion and export | N/A | Nothing is stored about a visitor. |
| A.6 | Contact channel | OPEN | At task 20: a contact link on the demo, the same one the site uses, checked by sending a message to it. |
| A.7 | Legal entity | OPEN | `LICENSE` names Lawal Oyinlola; the images and the brand credit name IAM LAWAL LTD. Pick one publisher for the demo's footer at task 20, and match the CAC certificate character for character if it is the company. |
| C.9 | No deceptive claims | PASS | The README status was out of date ("the rest of CI and the UI are still to come"), so task 19 updated it. Every claim now maps to shipped code: the engine, the CLI, CI and the static UI work; the assistant is "later" and does not exist yet; the rates are called "offline and untuned". The rates were checked again on 2026-12-30 with `litir analyze corpus`: 76 of 506 (15.0%) and 7 of 30 (23.3%), the same as the README. |
| C.10 | Arbitration | N/A | No US consumer product, no terms. |
| C.11 | Auto-renewal | N/A | No billing. |
| C.12 | DMCA agent | N/A | No uploads (no upload handler or file field; `demo.spec.ts`). |
| C.13 | US state privacy laws | N/A | No personal data collected and no sales. |
| D.14 | GDPR | N/A | No personal data collected from visitors (see the jurisdiction note). The corpus does hold personal data: see "Third-party content" below. |
| D.15 | Cookies and tracking | PASS | No cookie is set before or after interaction. The one browser storage, the scroll position in `sessionStorage`, serves a function the visitor uses and leaves the browser never. |
| E.16 | App store labels | N/A | Web only. |
| F.17 | Location, biometric, health | N/A | None. |
| F.18 | AI features | N/A | No AI in milestone 1. Milestone 2 runs a local model on Ollama, with no third-party provider; check again then. |
| F.19 | Children | N/A | A professional portfolio demo with no accounts and nothing aimed at children. |
| F.20 | Payments | N/A | None. |

## Third-party content (not a numbered control)

| Item | Result | Evidence |
| --- | --- | --- |
| Licences | PASS | The six sublime-rules emails are MIT, and their `LICENSE` travels with them (`corpus/public/sublime/`). The vendored lists are MIT (Sublime) and Unicode License v3, each licence next to the file (`src/litir/data/SOURCE.md`). IANA's RDAP bootstrap is public data. The Phishing Pot sample (CC BY-NC 4.0) is not redistributed: `corpus/external/` is gitignored and was never committed (`git log --all -- corpus/external` is empty). Only its counts are published, with credit. |
| Non-commercial terms | Watch | Phishing Pot is CC BY-NC 4.0. A portfolio lab is non-commercial use. If the lab is ever sold or used in paid work by IAM LAWAL LTD, check those terms first. |
| Real names in the samples | Low exposure | Two of the sublime-rules samples impersonate Sublime Security's own staff. The demo shows the display names "Joshua Kamdjou" and "Ian Thiel" with the defanged sender addresses, and the raw files hold `ian@` and `josh@` addresses at sublimesecurity.com. Sublime published them in an MIT test corpus, and the demo labels them phishing. Decided in task 19 (D-156): keep the names as they are, and credit Sublime as the source. |
| Brand names | Low exposure | Phishing samples and the watchlist name real brands (Amazon, FedEx, Robinhood, Twitter, and others). The use is descriptive: the tool detects impersonation, and the demo labels each one phishing. No brand logo is used in the UI. |

## In one sentence each

- **Exposed:** nothing that the app does today. The real items arrive with the host at
  task 20: a privacy note naming the host and its logs, a contact link, and one publisher
  name.
- **N/A and why:** most rules, because the demo collects nothing, sells nothing, takes no
  uploads and has no accounts.
- **Needs a lawyer:** nothing at this stage. That changes if the lab is ever commercial
  (Phishing Pot's licence) or if a hosted version accepts other people's email (the plan's
  "invite only" tier). That tier needs a real NDPA and GDPR review before it opens.
