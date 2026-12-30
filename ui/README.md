# Litir Triage UI

The triage view for the Litir Triage engine (tasks 14 to 18). Next.js 16, TypeScript, Tailwind CSS 4
and shadcn/ui on Radix (D-150). It reads static JSON that the CLI writes; it calls no API.

```sh
pnpm install --frozen-lockfile
pnpm dev      # http://localhost:3000
pnpm test     # Vitest: tokens only, WCAG contrast, and the triage list against the JSON
pnpm exec playwright install chromium   # once: the browser the pinned Playwright expects
pnpm exec playwright test               # browser tests; builds and starts the app on port 3100
pnpm exec playwright test --ui          # the same, step by step in Playwright's window
pnpm lint
pnpm build
```

- Design: `../PRODUCT.md` (who it is for) and `../DESIGN.md` (the visual system). Tokens:
  `app/globals.css`. Components use the tokens and Tailwind's spacing scale, never a
  raw colour or an arbitrary value; `tests/tokens.test.ts` checks it.
- Components: `components/ui/` is shadcn's code, added with `pnpm dlx shadcn@4.24.1 add <name>`;
  `components/` holds this app's own.
- Data: `data/verdicts.json` is written by `uv run python scripts/ui_data.py` from the
  repository root (the committed emails, analysed offline); a pytest test fails if it is out of
  date. `lib/verdicts.ts` checks it when the app builds. `data/bands.json` (the scores where
  each label starts, from `rules/bands.yml`) comes from the same script; `lib/bands.ts` checks it.
- Evidence panels (task 17): the score bar (`components/reasons.tsx`), the evidence grid by area
  (`checks.tsx`) and the indicators table (`indicators.tsx`, Copy gives the defanged value),
  between the email's header and its body.
- Email view: `public/bodies/<id>.json` is cleaned at build (`src/litir/view.py`), then shown
  in an iframe with an empty `sandbox` and its own CSP (`lib/body.ts`). `tests/e2e/sandbox.spec.ts`
  proves the sandbox and the CSP each on their own, with a body nh3 never cleaned.
- Routes: `/` is the triage list, `/email/<message_id>` one email (built ahead of time, one page
  per email), `/tokens` the token specimen sheet from task 14.
- Before writing Next.js code, read `node_modules/next/dist/docs/` (see `AGENTS.md`).
