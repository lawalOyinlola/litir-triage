// Turn the static export in out/ into Vercel's Build Output (.vercel/output), so the hosted demo
// sends the same headers as scripts/serve-static.mjs (task 20, D-157): headers.json on every
// response, and on each page a CSP with the hashes of that page's own inline scripts (csp.mjs).
// vercel.json runs it after `next build`. Vercel uses .vercel/output when a build writes it.
//
//   node scripts/vercel-output.mjs
import { cp, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises"
import { join, relative, resolve, sep } from "node:path"
import { fileURLToPath } from "node:url"

import { pageCsp } from "./csp.mjs"

const CSP = "Content-Security-Policy"
// The page a missing address gets. Any path that is not a page gets its CSP, so the 404 page's
// own scripts run wherever it is shown.
const NOT_FOUND = "404.html"

const escape = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")

// "index.html" is "/", "email/x.html" is "/email/x".
export const urlPath = (file) => "/" + file.replace(/(^|\/)index\.html$/, "").replace(/\.html$/, "")

// The paths a page is served at, as a pattern. The host also serves the home page's own file
// name, "/index.html" (it has no override), and every page with one slash on the end
// ("/privacy/"), so those addresses take the page's own CSP too.
const pathPattern = (file) => (file === "index.html" ? "/(?:index\\.html/?)?" : escape(urlPath(file)) + "/?")

// The Build Output config for a set of pages ({ file, html }), given headers.json.
export function vercelConfig(headers, pages) {
  const withCsp = (html) => ({ ...headers, [CSP]: pageCsp(headers[CSP], html) })
  const notFound = pages.find((page) => page.file === NOT_FOUND)
  if (!notFound) throw new Error(`out/${NOT_FOUND} is missing`)
  const paths = pages.map((page) => pathPattern(page.file))
  return {
    version: 3,
    routes: [
      // Read-only: anything but GET and HEAD is refused, as serve-static.mjs does.
      {
        src: "/.*",
        methods: ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"],
        status: 405,
        headers: { ...headers, Allow: "GET, HEAD" },
      },
      // Each page with its own CSP. The paths do not overlap, so each response gets one CSP.
      ...pages.map((page) => ({ src: `^${pathPattern(page.file)}$`, headers: withCsp(page.html), continue: true })),
      { src: `^(?!(?:${paths.join("|")})$).*$`, headers: withCsp(notFound.html), continue: true },
      { handle: "filesystem" },
      // No file for the path: the 404 page, with a 404. The host checks these routes only after
      // the filesystem misses. Without this route the host shows its own 404 page, whose inline
      // script the 404 CSP blocks.
      { src: "/.*", dest: urlPath(NOT_FOUND), status: 404 },
      { handle: "error" },
      { src: "/.*", dest: urlPath(NOT_FOUND), status: 404 },
    ],
    // Serve "email/x.html" at "/email/x", as a static host with clean URLs does.
    overrides: Object.fromEntries(
      pages.filter((page) => page.file !== "index.html").map((page) => [page.file, { path: urlPath(page.file).slice(1) }]),
    ),
  }
}

async function htmlFiles(root, folder = root) {
  const found = []
  for (const entry of await readdir(folder, { withFileTypes: true })) {
    const path = join(folder, entry.name)
    if (entry.isDirectory()) found.push(...(await htmlFiles(root, path)))
    else if (entry.name.endsWith(".html")) found.push(relative(root, path).split(sep).join("/"))
  }
  return found.sort()
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const ui = resolve(fileURLToPath(import.meta.url), "../..")
  const out = join(ui, "out")
  const output = join(ui, ".vercel", "output")
  const headers = JSON.parse(await readFile(join(ui, "headers.json"), "utf8"))
  const pages = await Promise.all(
    (await htmlFiles(out)).map(async (file) => ({ file, html: await readFile(join(out, file), "utf8") })),
  )
  await rm(output, { recursive: true, force: true })
  await mkdir(output, { recursive: true })
  await cp(out, join(output, "static"), { recursive: true })
  await writeFile(join(output, "config.json"), JSON.stringify(vercelConfig(headers, pages), null, 2) + "\n")
  console.log(`.vercel/output: ${pages.length} pages, each with its own CSP`)
}
