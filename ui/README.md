# Litir Triage UI

The triage view for the Litir Triage engine (tasks 14 to 18). Next.js 16, TypeScript, Tailwind CSS 4
and shadcn/ui on Radix (D-150). It reads static JSON that the CLI writes; it calls no API.

```sh
pnpm install --frozen-lockfile
pnpm dev      # http://localhost:3000
pnpm test     # Vitest: tokens only, and WCAG contrast of the tokens
pnpm lint
pnpm build
```

- Design: `../PRODUCT.md` (who it is for) and `../DESIGN.md` (the visual system). Tokens:
  `app/globals.css`. Components use the tokens and Tailwind's spacing scale, never a
  raw colour or an arbitrary value; `tests/tokens.test.ts` checks it.
- Components: `components/ui/` is shadcn's code, added with `pnpm dlx shadcn@4.24.1 add <name>`;
  `components/` holds this app's own.
- Before writing Next.js code, read `node_modules/next/dist/docs/` (see `AGENTS.md`).
