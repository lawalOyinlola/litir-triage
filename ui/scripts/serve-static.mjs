// Serves the static export (out/) the way a static host does (task 18, D-155), for Playwright and
// for a local look at the demo: "/email/<id>" is out/email/<id>.html, anything not built is
// out/404.html with status 404, and every response carries the headers in headers.json, which the
// host's config will copy at task 20. An HTML page's CSP also lists the hashes of its own inline
// scripts (csp.mjs). Read-only: GET and HEAD, nothing else, nothing written.
//
//   node scripts/serve-static.mjs [port]
import { createReadStream } from "node:fs"
import { readFile, stat } from "node:fs/promises"
import { createServer } from "node:http"
import { extname, join, resolve, sep } from "node:path"
import { fileURLToPath } from "node:url"

import { pageCsp } from "./csp.mjs"

const ui = resolve(fileURLToPath(import.meta.url), "../..")
const root = join(ui, "out")
const headers = JSON.parse(await readFile(join(ui, "headers.json"), "utf8"))
const port = Number(process.argv[2] ?? 3100)

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".txt": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".ico": "image/x-icon",
  ".png": "image/png",
}

const isFile = (path) => stat(path).then((s) => s.isFile(), () => false)

// The file for a URL path, or null. A path that leaves out/ (".." or an encoded one) is null.
async function find(pathname) {
  let path
  try {
    path = decodeURIComponent(pathname)
  } catch {
    return null
  }
  if (path.includes("\0")) return null
  const base = resolve(root, "." + path)
  if (base !== root && !base.startsWith(root + sep)) return null
  for (const candidate of [base, base + ".html", join(base, "index.html")]) {
    if (await isFile(candidate)) return candidate
  }
  return null
}

createServer(async (req, res) => {
  for (const [name, value] of Object.entries(headers)) res.setHeader(name, value)
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, { Allow: "GET, HEAD" }).end()
    return
  }
  // A request target that is not a URL ("http://%") would throw here and stop the server.
  let pathname
  try {
    pathname = new URL(req.url ?? "/", "http://localhost").pathname
  } catch {
    res.writeHead(400).end()
    return
  }
  const file = await find(pathname)
  const path = file ?? join(root, "404.html")
  const type = TYPES[extname(path)] ?? "application/octet-stream"
  if (extname(path) === ".html") {
    const html = await readFile(path, "utf8")
    res.setHeader("Content-Security-Policy", pageCsp(headers["Content-Security-Policy"], html))
    res.writeHead(file ? 200 : 404, { "Content-Type": type })
    res.end(req.method === "HEAD" ? undefined : html)
    return
  }
  res.writeHead(file ? 200 : 404, { "Content-Type": type })
  if (req.method === "HEAD") res.end()
  else createReadStream(path).pipe(res)
}).listen(port, "127.0.0.1", () => console.log(`out/ on http://localhost:${port}`))
