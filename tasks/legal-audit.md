# Legal pass: milestone 1 (task 19)

The `legal-compliance` pass of milestone 1, run 2026-12-30, and updated in task 20 when the
demo got its host, publisher, privacy note and contact (D-157). One line per control: PASS, FAIL,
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
| A.1 | Privacy policy | PASS locally, live check open | Task 20 (D-157) adds `/privacy` (`ui/app/privacy/page.tsx`), linked from the footer on every page but `/tokens`, the token specimen page, which has no footer: no cookies, no analytics, the one `sessionStorage` value and that it is never sent, the host and its request logs, where the emails come from, and the contact. For how long the host keeps logs, it points to Vercel's privacy notice instead of a number this project cannot promise. `demo.spec.ts` checks the footer links on the list, the privacy page, an email and the 404. Live check at deploy: `curl -s -o /dev/null -w "%{http_code}" https://litir.lawaloyinlola.com/privacy` must be 200, not a redirect. lawaloyinlola.com still has no privacy page. |
| A.2 | Terms | N/A | No accounts to suspend and no service to limit. The code and docs are MIT (`LICENSE`), which already disclaims warranty. The demo says what it is. The top bar's "for SigKollect" (shown from the `lg` width up) does not say the company is fictional, so `/privacy`, linked from every page's footer, says it in its first paragraph. The footer and `/privacy` say the emails are test data. |
| A.3 | Data collected | PASS | None by the app. No cookie: no `Set-Cookie` header, and no cookie code in `ui/`. No analytics, no error tracker and no external font or script at runtime (`demo.spec.ts`: no request off the origin on any page). `sessionStorage` keeps the list's scroll position in the visitor's own browser; it is never sent. |
| A.4 | Processors | PASS | One: Vercel Inc. (United States) hosts the demo and keeps its request logs. `/privacy` names it and links its privacy notice. No other service receives anything: `demo.spec.ts` finds no request off the origin on any page. |
| A.5 | Deletion and export | N/A | Nothing is stored about a visitor. |
| A.6 | Contact channel | OPEN until a test message arrives | The footer's Contact link and `/privacy` give the address lawaloyinlola.com already publishes (`BRAND.email` there; `CONTACT` in `ui/components/site-footer.tsx`). Not yet checked: a message to it from an unrelated account, which Lawal sends and confirms. |
| A.7 | Legal entity | PASS | Decided in task 20 (D-157): Lawal Oyinlola publishes the demo, as `LICENSE` already says. The footer and `/privacy` use that name (`PUBLISHER` in `ui/components/site-footer.tsx`). The images may keep their ⅃AWA⅃ brand credit. A switch to IAM LAWAL LTD has its own checklist below. |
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
| Licences | PASS | The six sublime-rules emails are MIT, and their `LICENSE` travels with them (`corpus/public/sublime/`). The demo copies their headers, verdicts and disarmed bodies, so it carries the notice too: `ui/public/licenses/sublime-rules.txt` (in the export at `/licenses/sublime-rules.txt`) names each sample and its `/bodies/<message ID>.json` and holds their `LICENSE` unchanged; `tests/test_ui_data.py` fails if it drifts from the corpus copy or the manifest. The vendored lists are MIT (Sublime) and Unicode License v3, each licence next to the file (`src/litir/data/SOURCE.md`). IANA's RDAP bootstrap is public data. The Phishing Pot sample (CC BY-NC 4.0) is not redistributed: `corpus/external/` is gitignored and was never committed (`git log --all -- corpus/external` is empty). Only its counts are published, with credit. |
| Non-commercial terms | Watch | Phishing Pot is CC BY-NC 4.0. A portfolio lab is non-commercial use. If the lab is ever sold or used in paid work by IAM LAWAL LTD, check those terms first. |
| Real names in the samples | Low exposure | Two of the sublime-rules samples impersonate Sublime Security's own staff. The demo shows the display names "Joshua Kamdjou" and "Ian Thiel" with the defanged sender addresses, and the raw files hold `ian@` and `josh@` addresses at sublimesecurity.com. Sublime published them in an MIT test corpus as phishing (CEO fraud from Gmail addresses), and the corpus files them in the phishing tier. The demo does not show that tier: it shows the engine's verdict, and the engine calls both clean (scores 0 and 20), two of the misses in the detection rate. So a visitor sees a real person's name on an email stamped clean, which could read as a genuine message from them. The exposure stays low: the sender addresses are Gmail addresses, not Sublime's, the names are public and published by Sublime for this use, and the demo says nothing about either person. It is higher than "labelled phishing" suggested, so the task 20 credit should say the samples are phishing test emails from Sublime's corpus. Decided in task 19 (D-156): keep the names as they are, and credit Sublime as the source. |
| Brand names | Low exposure | Phishing samples and the watchlist name real brands (Amazon, FedEx, Robinhood, Twitter, and others). The use is descriptive: the tool detects impersonation, and the demo labels each one phishing. No brand logo is used in the UI. |

## If IAM LAWAL LTD publishes it later

Lawal Oyinlola publishes the demo (D-157). The company is the better publisher only if it offers
a paid service and wants this lab as its showcase. If that happens, do these steps in this order,
and record the change as a new decision. Nothing below is legal advice: steps 1 and 2 need a
lawyer or an accountant in Nigeria.

1. **Check the non-commercial terms first.** A company showcase can count as commercial use.
   - Phishing Pot is CC BY-NC 4.0. Only its counts are published, but they come from it. Ask
     the publisher, or drop the Phishing Pot numbers and measure on a corpus with open terms.
   - Check the free tiers of the threat-intel lookups (VirusTotal's public API and abuse.ch's
     URLhaus) for commercial use, before the company runs them.
   - Vercel: "You shall only use the Services under a Hobby plan for your personal or
     non-commercial use" (Vercel Terms of Service, section 4, read 2026-12-30). Move the
     project to a paid plan, or to a host whose terms allow it, under the company's account.
2. **Give the company the copyright.** A short written assignment from Lawal Oyinlola to the
   company, then change the copyright line in `LICENSE` to the company's name exactly as on
   the CAC certificate. Past commits stay authored by Lawal Oyinlola; that is fine.
3. **Name the company exactly.** Set `PUBLISHER` in `ui/components/site-footer.tsx` (the
   footer and `/privacy` read it) to the name on the CAC certificate, character for character.
   Add the RC number and the registered address to `/privacy`, the same everywhere they appear.
4. **Give the company a contact.** A monitored company address in `CONTACT` (same file). Send
   it a test message from an unrelated account and confirm it arrives (A.6).
5. **Update the privacy note.** The company becomes the data controller for the host's logs.
   Check whether the company must register with the Nigeria Data Protection Commission, and
   sign the host's data processing terms in the company's name.
6. **Move the accounts.** The Vercel project and the domain to company-owned accounts; the
   GitHub repository to a company organisation if wanted (GitHub redirects the old address).
7. **Change every place that names the publisher.** The README, the lab page on
   lawaloyinlola.com, the case study in cybersecurity-portfolio, the master CV and any post.
   Write the brand as ⅃AWA⅃ in prose and "IAM LAWAL LTD" in legal text and alt text.
8. **Run the `legal-compliance` pass again**, and update this file.

## In one sentence each

- **Exposed:** nothing that the app does today. Task 20 added the privacy note, the contact
  link and the publisher name; open until checked live: `/privacy` returns 200 on the host,
  and a test message reaches the contact address.
- **N/A and why:** most rules, because the demo collects nothing, sells nothing, takes no
  uploads and has no accounts.
- **Needs a lawyer:** nothing at this stage. That changes if the lab is ever commercial
  (Phishing Pot's licence) or if a hosted version accepts other people's email (the plan's
  "invite only" tier). That tier needs a real NDPA and GDPR review before it opens.
