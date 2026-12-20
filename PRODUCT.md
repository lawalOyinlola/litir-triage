# Product

## Register

product

## Users

Two people, both on a laptop in daylight, and the second sometimes on a phone.

- **SigKollect's IT lead**, the one person who handles security at a small fictional payments
  company. Staff forward suspicious emails; the IT lead clears that queue between other jobs, in a
  bright open-plan office. They know email and accounts well but are not a full-time analyst. They
  need to decide quickly and be able to explain the decision to the person who reported it.
- **A hiring manager or reviewer** who opens the read-only demo from a CV or LinkedIn link, for a
  few minutes. They judge whether the engine's reasoning is sound and whether the builder
  understands security and frontend craft.

## Product Purpose

Litir Triage reads a reported email and says whether it is phishing, suspicious or clean, with
every reason it fired, the authentication results and the indicators to block. The main screen's
job is **decide and explain**: open a reported email, see the verdict and the exact reasons in
seconds, and trust it enough to act (block a sender or domain, reply to the reporter). Success is
a decision the IT lead can defend in one sentence, and a reviewer who can follow the engine's
reasoning without a walkthrough.

## Brand Personality

**Calm, exact, plain-spoken.** A careful colleague, not an alarm. No threat theatre: a phishing
verdict is stated once, clearly, with its evidence. Every number and label is precise. Wording is
readable by a non-specialist the first time; technical terms (DMARC, SPF) appear with what they
mean for this email.

Feels closest to: Linear (quiet chrome, dense lists, colour only for state), Fastmail and Proton
Mail (a list and a reading pane people already know, warnings inline with the message), Stripe
Dashboard (light, precise tables and detail pages that explain each event) and GitHub's pull
request checks (each check listed with its result and reason).

## Anti-references

- **Hacker terminal:** green on black, glitch effects, neon "cyber" styling, matrix fonts.
- **Enterprise SIEM:** wall-to-wall widgets, tiny grey text, ten severity colours.
- **Alarm theatre:** red everywhere, skulls, flashing "THREAT DETECTED" banners.
- **SaaS template:** hero metrics, gradient accents, identical card grids, glassmorphism.

## Design Principles

1. **Evidence before verdict.** A verdict is only as good as the reasons under it; every label
   links to the rule, check or indicator that produced it.
2. **Calm states, loud only once.** One clear signal per verdict; colour carries state, never
   decoration.
3. **Hostile content is contained and visibly so.** The email itself is shown as untrusted
   material, separate from the tool's own interface, never able to act.
4. **Familiar over clever.** A mail-client list and reading pane, standard controls, nothing the
   IT lead has to learn.
5. **Plain words, exact numbers.** Scores, dates and results are shown exactly; explanations are
   in everyday language.

## Accessibility & Inclusion

WCAG 2.2 AA throughout, plus: full keyboard use with a visible focus ring; reduced motion
respected; a verdict never shown by colour alone (word, icon and colour together); usable at 200%
zoom and on a phone; text contrast tested from the tokens (`ui/tests/tokens.test.ts`).
