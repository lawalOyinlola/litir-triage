# Litir Triage UI

The triage view for the Litir Triage engine (tasks 14 to 18). Next.js 16, TypeScript, Tailwind CSS 4
and shadcn/ui on Radix (D-150). It reads static JSON that the CLI writes; it calls no API.

```sh
pnpm install --frozen-lockfile
pnpm dev      # http://localhost:3000
pnpm test     # Vitest: tokens only, WCAG contrast, and the triage list against the JSON
pnpm exec playwright install chromium   # once: the browser the pinned Playwright expects
pnpm exec playwright test               # browser tests; builds the export and serves it on port 3100
pnpm exec playwright test --ui          # the same, step by step in Playwright's window
pnpm lint
pnpm build    # the static export, into out/
pnpm start    # serves out/ on http://localhost:3100 as a static host would (404s, headers)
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
  proves the sandbox, the frame's CSP and the page's CSP each on their own, with a body nh3 never
  cleaned.
- Routes: `/` is the triage list, `/email/<message_id>` one email (built ahead of time, one page
  per email), `/privacy` the privacy note (task 20), `/tokens` the token specimen sheet from task 14. Any other address, an unknown
  email id included, is `out/404.html` with status 404.
- Read-only demo (task 18, D-155): `next build` writes a static export (`output: "export"`), so
  the demo runs no server and takes nothing in. `headers.json` holds the page headers (a CSP of
  its own, `nosniff`, no framing, no referrer); `scripts/serve-static.mjs` sends them locally. The page CSP is a fourth layer for the email frame,
  which inherits it: it stops every script, every load and the meta refresh. Next.js writes
  inline scripts that differ per page, so `scripts/csp.mjs` adds each page's own script hashes
  to its CSP (task 19), and the page CSP needs no `'unsafe-inline'` for scripts. `tests/e2e/demo.spec.ts` opens every page and checks that no
  request leaves the origin and nothing is blocked.
- Hosting (task 20, D-157): Vercel, at `litir.lawaloyinlola.com`. `vercel.json` turns off the
  Next.js preset and runs `scripts/vercel-output.mjs` after `next build`. It copies `out/` into
  `.vercel/output/` and writes a `config.json` with the same headers as `serve-static.mjs`: each
  page's own CSP, the 404 page's CSP on any other path, 405 for any method but GET and HEAD,
  clean URLs, and `404.html` with status 404. In the Vercel project the root directory is `ui`.
- Footer and privacy (task 20, D-157): `components/site-footer.tsx` names the publisher
  (Lawal Oyinlola, linked to lawaloyinlola.com/security/labs), credits Sublime's samples with their licence (`public/licenses/`), and
  links `/privacy` and the contact address. Change `app/privacy/page.tsx` whenever what the
  demo stores or who hosts it changes.
- Before writing Next.js code, read `node_modules/next/dist/docs/` (see `AGENTS.md`).
