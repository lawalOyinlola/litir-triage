---
name: Litir Triage
description: Phishing triage for a small company's IT lead. Ink on warm paper.
colors:
  paper: "oklch(0.982 0.005 85)"
  desk: "oklch(0.955 0.008 85)"
  sheet: "oklch(0.992 0.003 85)"
  ink: "oklch(0.25 0.03 275)"
  ink-soft: "oklch(0.46 0.02 275)"
  ink-indigo: "oklch(0.44 0.15 275)"
  indigo-wash: "oklch(0.94 0.025 275)"
  focus-ring: "oklch(0.52 0.16 275)"
  hairline: "oklch(0.88 0.01 85)"
  field-edge: "oklch(0.86 0.012 85)"
  muted-paper: "oklch(0.95 0.007 85)"
  error-red: "oklch(0.5 0.18 27)"
  verdict-clean: "oklch(0.47 0.11 150)"
  verdict-suspicious: "oklch(0.5 0.11 65)"
  verdict-phishing: "oklch(0.5 0.18 27)"
typography:
  headline:
    fontFamily: "Atkinson Hyperlegible Next, system-ui, sans-serif"
    fontSize: "1.875rem"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "-0.025em"
  title:
    fontFamily: "Atkinson Hyperlegible Next, system-ui, sans-serif"
    fontSize: "1.5rem"
    fontWeight: 600
    lineHeight: 1.33
  body:
    fontFamily: "Atkinson Hyperlegible Next, system-ui, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "Atkinson Hyperlegible Next, system-ui, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 600
    lineHeight: 1.43
  data:
    fontFamily: "Atkinson Hyperlegible Mono, ui-monospace, monospace"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.43
rounded:
  sm: "0.225rem"
  md: "0.3rem"
  lg: "0.375rem"
spacing:
  xs: "0.25rem"
  sm: "0.5rem"
  md: "0.75rem"
  lg: "1.5rem"
  xl: "2.5rem"
components:
  button-primary:
    backgroundColor: "{colors.ink-indigo}"
    textColor: "{colors.paper}"
    rounded: "{rounded.lg}"
    height: "2rem"
  button-outline:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.ink}"
    rounded: "{rounded.lg}"
    height: "2rem"
  stamp-phishing:
    textColor: "{colors.verdict-phishing}"
    typography: "{typography.data}"
    rounded: "{rounded.sm}"
  row-selected:
    backgroundColor: "{colors.indigo-wash}"
    textColor: "{colors.ink}"
---

# Design System: Litir Triage

## 1. Overview

**Creative North Star: "The Sorting Desk"**

Litir is Gaelic for "letter". The interface is a post room's sorting desk: each reported email is
laid out on paper, examined, stamped once with its verdict and filed. The paper is warm and quiet;
the ink is a deep indigo-black; colour appears only where a verdict is stamped or where the one
thing in focus sits. The IT lead works in daylight between other jobs, and a reviewer opens the
demo for a few minutes, so the desk is light, legible at a glance and familiar: a mail-client list
and a reading pane, as in Fastmail or Proton Mail, with the calm density of Linear and the
explained detail of Stripe's event pages and GitHub's check runs.

The system rejects, by name, the four anti-references in PRODUCT.md: the **hacker terminal**
(green on black, glitch, neon), the **enterprise SIEM** (widget walls, tiny grey text, ten
severity colours), **alarm theatre** (red everywhere, flashing "THREAT DETECTED") and the **SaaS
template** (hero metrics, gradients, identical card grids, glass).

**Key Characteristics:**
- Light first: warm paper neutrals (hue 85) with indigo-black ink (hue 275); no pure white or black.
- Restrained colour: one ink-indigo accent under 10% of any screen, plus three verdict inks.
- One humanist family for everything, its mono sibling only for data an analyst compares.
- Flat: depth from the paper and desk layers and 1px hairlines, never from shadow.
- Motion only on a state change, 150 to 200 ms, ease-out-quart; none under reduced motion.

## 2. Colors

Ink on warm paper, with a single indigo for focus and action and three verdict inks that each
carry a word and an icon.

### Primary
- **Ink Indigo** (oklch(0.44 0.15 275)): the one accent. The primary action button, links and
  keyboard focus. Never decoration, never a background block.

### Neutral
- **Paper** (oklch(0.982 0.005 85)): the page and the reading pane.
- **Desk** (oklch(0.955 0.008 85)): the layer under the paper: the triage list column, toolbars.
- **Sheet** (oklch(0.992 0.003 85)): a raised sheet of paper when one is needed (popovers).
- **Ink** (oklch(0.25 0.03 275)): all body text and headings.
- **Soft Ink** (oklch(0.46 0.02 275)): secondary text: timestamps, labels, helper text.
- **Indigo Wash** (oklch(0.94 0.025 275)): a selected row.
- **Hairline** (oklch(0.88 0.01 85)) and **Field Edge** (oklch(0.86 0.012 85)): dividers and
  input borders.

### Verdict inks
- **Clean Green** (oklch(0.47 0.11 150)), **Suspicious Ochre** (oklch(0.5 0.11 65)), **Phishing
  Red** (oklch(0.5 0.18 27)): text on a 10% wash of themselves, with a 30% border. Tested at 4.5:1
  or more (`ui/tests/tokens.test.ts`).

### Named Rules
**The Wash Rule.** A verdict colour appears on its stamp, and for a phishing or suspicious email
also as a faint wash: 8% of the verdict ink behind its row in the list (12% on hover) and behind
its header in the reading pane. Text on a wash stays Ink or Soft Ink; a stamp on a washed row sits
on the Sheet, since a second wash would leave its word under 4.5:1. Clean emails get no wash, and
nothing else is tinted: red everywhere is alarm theatre. (Changed 2026-12-30 from the One Stamp
Rule, which allowed the stamp only, at Lawal's request: risky rows must stand out before anyone
reads a stamp.)

**The Ink Budget Rule.** Ink Indigo covers under 10% of any screen. If a screen looks blue, an
accent became decoration.

## 3. Typography

**Body Font:** Atkinson Hyperlegible Next (with system-ui)
**Label/Mono Font:** Atkinson Hyperlegible Mono (with ui-monospace)

**Character:** Designed by the Braille Institute so that easily confused letters (I, l, 1; O, 0)
are drawn apart. That is the job: a lookalike domain such as `paypa1` or `rnicrosoft` must look
wrong at a glance. Humanist and plain, it reads as a careful colleague, not a terminal.

### Hierarchy
- **Headline** (600, 1.875rem, 1.2): one per screen: the email's subject in the reading pane.
- **Title** (600, 1.5rem, 1.33): section heads inside the reading pane.
- **Body** (400, 1rem, 1.5): explanations; capped at 65ch.
- **Label** (600, 0.875rem, 1.43): field and section labels in Soft Ink.
- **Data** (mono 400, 0.875rem, 1.43): addresses, headers, IOCs, scores, hashes.

### Named Rules
**The Compare Rule.** Mono is only for text someone compares character by character. Never for
headings, buttons or prose.

## 4. Elevation

Flat. Depth comes from two paper layers (Desk under Paper) and 1px Hairlines. No shadows at rest;
a popover may take the Sheet colour and a Hairline border. Glass and blur are forbidden.

### Named Rules
**The Flat Desk Rule.** If a surface needs a shadow to be seen, the layout is wrong: separate it
with the Desk layer or a Hairline instead.

## 5. Components

### Buttons
- **Shape:** gently rounded (0.375rem).
- **Primary:** Ink Indigo with Paper text, for the one main action on a screen (Block sender).
- **Outline:** Paper with a Hairline border and Ink text, for secondary actions (Copy defanged).
- **Ghost:** text only, for low-weight actions (Mark as reviewed).
- **Focus:** one ring for everything that takes keyboard focus: 2px of Focus Ring, 2px clear of
  the element, keyboard only (`:focus-visible`). Inside the scrolling list it sits 2px inside the
  row so it is not clipped. It is unlayered in `globals.css`, so no component can turn it off, and
  it is tested at 3:1 on every ground it meets.

### States
- **Loading:** a block the size of what is coming, in Muted, with no pulse; screen readers hear
  "Loading the email".
- **Empty:** one line in Soft Ink saying why the list is empty and, when it helps, the way out
  ("Clear the search"). A long search term is cut to one line with an ellipsis; the search box
  keeps at most 100 characters.
- **Error:** what failed, what still holds, and Try again. The email body failing leaves the
  verdict standing; a failure in the pane leaves the list. Error text never repeats the raw error,
  which can be anything and any length.
- **Not found:** any address with no page, a link to no email included, gets the app's 404
  (`app/not-found.tsx`, written as `out/404.html`): the top bar without the search, a small "404"
  in Data type, one heading and the way back. The address from the link is not shown. A static
  host has one 404 page, so a link to no email no longer has its own (task 18).

### Verdict stamp (signature component)
- Word, icon and score in Data type, uppercase, small radius (0.225rem), verdict ink on its 10%
  wash with a 30% border. Shield-check, shield-alert, shield-x. Never colour alone.

### Evidence panels (task 17)
- Between the header and the email, in this order: the **score bar**, the **evidence grid**, the
  **indicators to block**. The page reads at a glance from the top: verdict, how the score was
  reached, which areas fired, what to block, then the email.
- Score bar: a 0.75rem track from 0 to 100 in Muted, filled by one segment per fired rule in the
  verdict's ink, each as wide as its weight (scaled to share the bar when the weights pass 100),
  with a 2px Paper gap between segments. Tick marks at the bands under it ("30 suspicious", "70
  phishing"; numbers only on a phone), then the sum in semibold ("40 + 50 + 20 + 40 = 150, capped
  at 100."). Shape encodes data here: the segment widths are the weights. Segments are tested at
  3:1 on the track.
- Evidence grid: one bordered container, two columns from `md`, one on a phone, with Hairlines
  between cells; not separate cards. A cell each for Sender, Links, Attachments and
  Authentication (and a full-width Message cell only when a message rule fired). Each cell: its
  name and "2 rules · +90" or "No rule fired", a one-line summary in Soft Ink, the rules that
  fired there (name, weight in Data type, sentence, ATT&CK link), then **Details**, a native
  disclosure, closed. A cell that fired a rule on a risky email carries the verdict's 8% wash; the
  others stay Paper, so the areas that matter stand out before anything is read.
- Indicators: one table (Kind, Value, Found in, Copy), sorted by kind, values in Data type and
  wrapping anywhere; on a phone "Found in" moves under the value. Copy all copies one line per
  indicator (kind, tab, value). Every copy is the defanged value; the button says "Copied" for 2
  seconds and a polite live region says it too; when the browser refuses, it says "Could not
  copy" and the text stays selectable.

### Reported email (task 16)
- A phishing or suspicious email's header (stamp, subject, From, Sent) sits on its verdict's wash
  with one line on what to do. A clean header stays plain.
- The email sits on the Sheet colour inside a Hairline, apart from the tool's own interface: a
  document placed on the desk. A label row above it says what is switched off and how many
  remote images were blocked. HTML first, with a Plain text switch when both parts exist.
- The HTML frame is a fixed 40rem and scrolls inside itself: with scripts off, the frame cannot
  measure its content to grow. Links keep their look; hovering shows the defanged target.

### Lists (triage list, task 15)
- Rows on the Desk layer, Hairline between rows, the selected row in Indigo Wash. Each row: sender,
  subject, time, verdict stamp. No cards, no nested containers.
- In the list, a clean stamp is quiet: word and icon in Soft Ink, no wash, no border. Most rows are
  clean, so a full stamp on each would bury the ones that need a look. The email pane always shows
  the full stamp.
- Phishing and suspicious rows carry their verdict's wash (The Wash Rule). The open email's row
  shows Indigo Wash instead, so the selection is never lost among them.

### Top bar
- One bar across both panes, on Paper with a Hairline under it, 3.5rem high: the envelope mark in
  Ink Indigo, "Litir Triage" in the title weight, "for SigKollect" in Soft Ink on wide screens,
  and the search on the right. On a phone it stays at the top while the page scrolls.
- The search filters the list as you type, on sender, subject and address (brackets in defanged
  addresses are ignored, so "example.com" finds "example[.]com"). Every word must match. The
  filter counts follow it. "/" focuses it, Escape clears it. On a phone it hides while an email is
  open, since the list it filters is hidden too.
- Selection changes at once, with no transition: the IT lead moves through the list many times a
  day, often by keyboard, and motion there only makes it feel slower.
- Dates are fixed and in UTC ("10 Dec 2026"), never relative: the demo is built ahead of time.

### Footer and privacy (task 20)
- One quiet line under every page but the token sheet, on Paper with a Hairline above it, in
  Label size and Soft Ink: who publishes the demo (the name links to the publisher's security
  labs), where the emails come from (with the licence link), Privacy and Contact. Links are
  underlined, so they read as links without colour. From `md` up every page is the height of the
  window and only its panes scroll, so the footer is always in view. On a phone it wraps and sits
  after the list.
- `/privacy` is a plain page in Body type, capped at 65ch, under the top bar without the search:
  one Headline, a date in Soft Ink, Title-size section heads, and the way back to the list.
  Links in it are Ink Indigo and underlined.

## 6. Do's and Don'ts

### Do:
- **Do** keep text on Paper or Desk in Ink or Soft Ink; check every new pair at 4.5:1 in the test.
- **Do** pair every verdict colour with its word and icon.
- **Do** use the Data mono for addresses, headers, IOCs and scores, and nothing else.
- **Do** separate regions with the Desk layer and 1px Hairlines.
- **Do** honour reduced motion and keep transitions to 150 to 200 ms on state changes.

### Don't:
- **Don't** look like a **hacker terminal**: no green on black, glitch, neon or matrix fonts.
- **Don't** build an **enterprise SIEM**: no widget walls, tiny grey text or ten severity colours.
- **Don't** stage **alarm theatre**: no red beyond the stamp and the Wash Rule's faint wash, no
  skulls, no flashing banners.
- **Don't** use the **SaaS template**: no hero metrics, gradient accents, identical card grids or
  glassmorphism.
- **Don't** use `border-left` or `border-right` over 1px as a coloured accent.
- **Don't** nest cards, or wrap a list row in a card.
- **Don't** use pure white (#fff) or pure black (#000), or any raw colour outside `globals.css`.
