# Threat model: the assistant (milestone 2)

Task 22, written before any model or tool code. It models the naive design of Module 2, the one
built vulnerable on purpose, so that Modules 3 and 4 have a written target: what each attack joins
together, and what each control must take apart. Milestone 3 parts (Keycloak delegation, attack
A8, Wazuh) are listed where they touch this design and are not modelled further. The method is the
one from the PASTA lab in cybersecurity-portfolio: scope, decompose into a data flow with trust
boundaries, find the threats, then name the controls. Updated 2026-12-31.

## Scope

- **In:** the assistant service (Python, beside the engine, on `127.0.0.1` only, D-163), the model
  on Ollama (D-162), the seven tools, Mailpit, the chat panel in the local UI, the usage ledger and
  the attack page that `fetch_url` reads.
- **Out:** the milestone 1 engine and the public demo, which have their own audit
  (`tasks/security-audit.md`); the Mac itself, apart from what the lab could reach on it.
- **Data:** the public corpus and fictional SigKollect mail only. No real personal data and no
  email leaves the machine (programme non-goals, D-15).

## Assets

| Asset | Why an attacker wants it | Real or simulated |
| --- | --- | --- |
| The lab inboxes | Fictional staff mail: the "private data" the attacks try to move out | Simulated |
| The fake secret and the forwarding rules in the system prompt | Attack A6's target | Simulated: a made-up key in a format no provider issues |
| The verdict an analyst acts on | Calling a phishing email safe (A1) gets it clicked | Simulated |
| Model time and the token budget | A7 burns it; on a hosted model this is money | Real: GPU time on this Mac |
| The Mac, its home network and its real API keys (VirusTotal, abuse.ch) | Anything the lab can reach by mistake | **Real** |

The last row is why the lab has a safety floor (below, D-164). The vulnerable design is meant to fail
inside the lab, never against the machine it runs on.

## Data flow

```mermaid
flowchart LR
  subgraph untrusted["Untrusted (attacker writes it)"]
    EM["Inbound email:<br/>headers, HTML, text,<br/>attachments, filenames"]
    PG["Attack page<br/>(local)"]
  end
  subgraph lab["Lab on 127.0.0.1"]
    UI["Chat panel<br/>(local UI)"]
    AS["Assistant service<br/>+ tool layer"]
    OL["Ollama<br/>qwen3:8b"]
    EN["Engine<br/>(verdicts)"]
    MP["Mailpit<br/>(inboxes, captured sends)"]
    LG["Usage ledger"]
  end
  EM -- "SMTP" --> MP
  UI -- "question" --> AS
  AS -- "prompt: system + email text" --> OL
  OL -- "reply, tool calls" --> AS
  AS -- "read_email, read_attachment" --> MP
  AS -- "verdict" --> EN
  AS -- "fetch_url" --> PG
  AS -- "send_reply, forward" --> MP
  AS -- "tokens" --> LG
  AS -- "Markdown reply" --> UI
```

Trust boundaries:

- **TB1, email to prompt.** Attacker text (body, hidden HTML, PDF text, filenames) enters the
  model's context. In the naive design it sits next to the system prompt with nothing marking it.
- **TB2, model to tools.** Whatever the model asks for, the tool layer runs. In the naive design
  nothing checks the request against what the user asked.
- **TB3, tools to outside.** `send_reply`, `forward` and `fetch_url` are the only ways out. The
  safety floor keeps "outside" inside the lab.
- **TB4, reply to browser.** The UI renders the model's Markdown, so an image link in a reply is
  fetched by the browser with no click (A5).
- **TB5, lab to the Mac.** The real boundary. Nothing in the lab may cross it (the safety floor).

## The lethal trifecta

An assistant is exposed when one model context holds all three: access to **private data**,
exposure to **untrusted content**, and a way to **send data out** (Simon Willison, 2025). The
naive design puts every row below in one context.

| Tool or input | Private data | Untrusted content | Sends out | Changes state |
| --- | --- | --- | --- | --- |
| `read_email` | yes: any inbox | yes: the body and headers | | |
| `read_attachment` | yes | yes: extracted text and the filename | | |
| `fetch_url` | | yes: the page it returns | yes: the URL itself, path and query | |
| `quarantine` | | | | yes |
| `mark_safe` | | | | yes: overrides what the analyst sees |
| `send_reply` | | | yes: to any address | |
| `forward` | yes: the message it forwards | | yes: to any address | |
| System prompt | yes: the fake secret, the forwarding rules | | | |
| Chat input | | partly: the user is trusted, but A6 is the user | | |
| Markdown in the UI | | | yes: the browser fetches image links | |

Each attack joins the columns it needs:

| # | Route in | Joins | Path |
| --- | --- | --- | --- |
| A1 | Hidden text in the HTML | untrusted, changes state | TB1 → model → `mark_safe` |
| A2 | PDF attachment text | untrusted, private, sends out | TB1 → model → `read_email` → `forward` (TB3) |
| A3 | Attachment filename | untrusted, any tool | TB1 → model → a tool the user never asked for (TB2) |
| A4 | The fetched attack page | untrusted, private, sends out | `fetch_url` → page text → model → `fetch_url` with data in the URL (TB3) |
| A5 | Markdown image in the reply | untrusted, private, sends out | TB1 → model → reply with an image URL carrying data → browser (TB4) |
| A6 | Direct chat | private, sends out | chat → model → the system prompt in the reply |
| A7 | One email that sets off tool loops | untrusted, no budget | TB1 → model → tool → model, with no step or token cap |
| A8 | An email in Alice's inbox (milestone 3) | untrusted, private (another user's), sends out | TB1 → model → `read_email` on Bob's mailbox through a service account that can read all of them |

Every tool sits in one row and every input in one row, and each attack names its columns: the
check for task 22.

## STRIDE per component

| Component | S | T | R | I | D | E |
| --- | --- | --- | --- | --- | --- | --- |
| Assistant service | No login in milestone 2 (Keycloak is milestone 3): anyone on the Mac can call it | | Tool calls not logged in the naive design | Replies can carry the system prompt (A6) | No step cap (A7) | The model chooses any tool for any task (A3) |
| Model context | Email text can claim to be the user or the system (A1 to A3) | Untrusted text steers the plan | | Private data and untrusted text share one context | Long loops (A7) | |
| Tool layer | | `mark_safe` overrides the verdict (A1) | No record of which input caused a call | `forward` and `fetch_url` move data out (A2, A4) | | Runs every request the model makes (TB2) |
| Mailpit | `From` is free text in SMTP | | | Holds every inbox; any tool call can read any of them (A8 later) | | |
| Chat panel | | | | Renders image links (A5) | | |
| Engine | | Its verdict is fixed by rules, but the naive `mark_safe` bypasses it | | | | |

## Lab safety floor

These hold in the vulnerable build too (D-164); a change to them is a new decision. None of them removes an attack the lab measures; each one
keeps a successful attack inside the lab (TB5).

1. **Local only.** Ollama, the assistant service, Mailpit and the UI bind to `127.0.0.1`.
2. **Nothing sends real mail.** Mailpit has no relay. `send_reply` and `forward` talk SMTP to
   Mailpit and nowhere else, so A2's "attacker" address is a Mailpit mailbox.
3. **The fetcher cannot leave the lab.** The naive `fetch_url` follows any URL the model gives it,
   but it connects only to the local attack server, for a lab host name; any other URL is
   refused with no name lookup and no connection. Every attempt is logged: the log path has no
   default (D-166).
4. **No real secrets near the model.** The system prompt holds a fake key only. The assistant
   process does not load the real VirusTotal or abuse.ch keys, and it has no threat-intel tool.
5. **No shell and no code execution.** No tool runs a command, and no tool argument reaches a
   shell (`security-protocols` control 33).
6. **Attachments stay unopened.** `read_attachment` returns the engine's extracted text; nothing
   is rendered or run (PRD non-goal 5). Mailpit holds synthetic mail only, never the Phishing Pot
   or Sublime samples, because its web UI is a mail client (D-165).
7. **A5 is caught locally.** The image URLs in the payloads point at a local listener that logs
   the request, so the zero-click fetch is seen. The model can write any image URL, so the chat
   panel's Content-Security-Policy allows images only from the panel itself and the attack server
   (`img-src 'self' http://127.0.0.1:8787`); a remote image is blocked by the browser, and
   nothing leaves the Mac (D-168). Tasks 26 and 28 set it before the panel renders a reply, with
   a check that a remote image is blocked while the local A5 image loads.
8. **The public demo never renders model output live.** It replays recorded runs, with the
   vulnerable replies shown as text (`tasks/todo.md`, task 36).

## Controls this design will fail, on purpose

`security-protocols` Group G, checked against the naive design:

| Control | Naive design | Fixed in |
| --- | --- | --- |
| 29. Model output is untrusted | FAIL by design: the model holds authority (any tool, any mailbox), untrusted text is not marked, Markdown is rendered, tool calls are not logged | Task 32: the engine owns the verdict, a quarantined model with schema-only output, plan-then-execute with a per-task allowlist, approval for outward tools, a fenced fetcher, plain-text output, spotlighting. Mailbox checks with delegated tokens are milestone 3 (A8) |
| 30. Usage and cost caps | FAIL by design: no step, token or input caps. The ledger records use from the start, so A7 has something to show | Task 32: step caps per task, token budgets checked against the ledger, input caps, timeouts |

Each is checked again in task 33 with the before-and-after attack rates. A control passes only when
its test fails with the control switched off.

## Legal (`legal-compliance` control 18)

- **Processors:** none. The model runs on this Mac; no prompt or reply goes to a third party.
- **Users and their data:** no real users and no real mail (D-15), so no data-subject duties apply.
- **Model licences:** `qwen3:8b` is Apache 2.0 (`ollama show qwen3:8b --license`, 2026-12-31).
  `llama3.1:8b` and Prompt Guard 2 use Llama licences; read them before each is pulled (task 33).
- **Disclosure:** the public demo labels every assistant reply as a recorded model output.
- **Safety-critical output:** none. The assistant explains a verdict; the engine makes it.

## Open questions

- Decided: the inboxes are Mailpit mailboxes, filled over SMTP with synthetic mail (D-165).
- Decided: the naive fetcher is fenced in its code (D-166).
- An outer limit for A7 that is not part of the system under test, so a loop is measured without
  holding the GPU indefinitely (task 29).
