# Litir Triage: product requirements

Lab 4 of the SigKollect programme. SigKollect is a fictional payments company with headquarters in
Lagos and customers in Nigeria and the EU. The programme PRD and the decision log (D-numbers) are in
the private workspace; this file holds what the app needs. Updated 2026-12-08.

## Pain

Phishing triage is the most common task for a first-line SOC analyst. At SigKollect it is done by
hand: an analyst opens a reported email, reads its headers, hovers over its links and decides. Each
report takes minutes, the checks change from one analyst to the next, and nothing records why an
email was called safe. Teams now add LLMs to this workflow, and an assistant that reads attacker
email and can act on it is the most direct prompt-injection target there is.

## Value

An analyst gets a verdict on a raw email in seconds, with every rule that fired and every indicator
defanged, from checks that give the same answer every time. In milestone 2 an assistant explains the
verdict and answers questions, and the design limits what that assistant can do even when an email
takes control of it. The lab measures that limit instead of claiming it.

## Who it is for

- **Users (fictional):** SigKollect's SOC and IT staff who triage emails reported by colleagues.
- **Readers (real):** hiring managers for AppSec, SOC and AI security roles, then learners who want
  to repeat the lab (programme D-18). Every claim in the write-up has evidence.

## Milestones

1. **The analyzer (this milestone, D-125).** A Python engine and CLI, then a Next.js triage UI. No
   AI.
2. **The assistant.** A local model on Ollama with tools, built vulnerable on purpose, attacked,
   then contained by design, with identity from the lab 3 Keycloak realm and events in Wazuh.

## Milestone 1 flows

1. `litir analyze message.eml` reads the raw bytes and prints a JSON verdict: score, label, the
   rules that fired with their reasons, authentication results and defanged indicators of
   compromise (IOCs) mapped to MITRE ATT&CK T1566.001 and T1566.002.
2. `litir analyze corpus/` runs the whole corpus and prints the detection rate on the phishing
   tiers and the false-positive rate on the benign tier.
3. The triage UI lists analysed emails with verdict badges. One email opens into three panels: the
   rendered email in a sandboxed iframe with remote images blocked, the reasons panel and the IOCs
   with a copy-defanged button.
4. A read-only demo of the UI on Vercel loads the public corpus already analysed. It accepts no
   uploads and makes no live lookups.

## Done for milestone 1

- Every flow above works from a fresh clone by following the README.
- Every rule has at least one test email that fires it and is checked in CI.
- The detection rate and the false-positive rate are measured and published, with the corpus they
  came from.
- The UI renders hostile HTML with no script execution and no remote loads, proven by a test email
  that tries both.
- CI runs the tests, Gitleaks, Semgrep and Trivy on every push.
- `security-protocols` controls that apply are checked with evidence; the results are in
  `tasks/security-audit.md`.
- The lab page and the case study are published, and the repository is public (D-126).

## Non-goals

The programme non-goals (D-15) apply: no real personal data, no email leaves the machine, no
malware detonation, no hosted service for other people's email. For this app:

1. **No AI in milestone 1.** The analyzer must stand on its own first, so the verdict never depends
   on a model.
2. **No uploads or live lookups in the public demo.** An upload box is a free scanner for strangers
   and a store of other people's mail (programme D-8).
3. **No login in milestone 1.** It runs on one laptop. Identity arrives in milestone 2 from the lab 3
   Keycloak realm, as part of the fix, so the before-and-after story is clear.
4. **No database.** Verdicts are JSON files. A database adds a schema and migrations for no
   question this milestone asks.
5. **No rendering or executing attachments.** Hash them, check their real type, scan macros and run
   YARA, and extract PDF text only.
6. **No mailbox integration (IMAP, Gmail, Microsoft Graph).** Input is a saved `.eml`. Mailbox
   access is a credential and consent problem that milestone 2 handles with Mailpit.
7. **No network or Windows event-log triage.** Suricata and Wazuh already cover network triage, and
   the lab has no Windows machine.
