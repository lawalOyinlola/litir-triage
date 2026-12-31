// scripts/vercel-output.mjs: the hosted demo gets the same headers as serve-static.mjs, with
// each page's own CSP (task 20).
import { describe, expect, it } from "vitest"

import headers from "@/headers.json"
import { pageCsp } from "@/scripts/csp.mjs"
import { urlPath, vercelConfig } from "@/scripts/vercel-output.mjs"

const CSP = "Content-Security-Policy"
const PAGES = [
  { file: "index.html", html: "<script>home()</script>" },
  { file: "email/abc123.html", html: "<script>email()</script>" },
  { file: "404.html", html: "<script>missing()</script>" },
]
const config = vercelConfig(headers, PAGES)
type Route = { src?: string; headers?: Record<string, string>; methods?: string[]; status?: number; handle?: string; dest?: string }
const routes = config.routes as Route[]

// The headers every route that matches a path would add, in order, as Vercel applies them.
function headersFor(path: string) {
  const seen: Record<string, string>[] = []
  for (const route of routes) {
    if (route.handle) break
    if (!route.methods && route.src && new RegExp(route.src).test(path)) seen.push(route.headers ?? {})
  }
  return seen
}

describe("vercelConfig", () => {
  it("maps file names to clean addresses", () => {
    expect(PAGES.map((page) => urlPath(page.file))).toEqual(["/", "/email/abc123", "/404"])
    expect(config.overrides).toEqual({ "email/abc123.html": { path: "email/abc123" }, "404.html": { path: "404" } })
  })

  it("gives each page exactly one CSP, with its own script hashes", () => {
    for (const page of PAGES) {
      const matched = headersFor(urlPath(page.file))
      expect(matched, page.file).toHaveLength(1)
      expect(matched[0]).toEqual({ ...headers, [CSP]: pageCsp(headers[CSP], page.html) })
    }
    // The host serves the home page at its file name too, and every page with a slash on the end.
    for (const [path, page] of [["/index.html", 0], ["/index.html/", 0], ["/email/abc123/", 1], ["/404/", 2]] as const) {
      expect(headersFor(path), path).toEqual([{ ...headers, [CSP]: pageCsp(headers[CSP], PAGES[page].html) }])
    }
  })

  it("gives any other path the 404 page's CSP, so the 404 page works wherever it is shown", () => {
    for (const path of ["/nope", "/email/unknown", "/bodies/abc123.json", "/email/abc123/x", "/_next/static/a.js"]) {
      const matched = headersFor(path)
      expect(matched, path).toHaveLength(1)
      expect(matched[0][CSP]).toBe(pageCsp(headers[CSP], PAGES[2].html))
    }
  })

  it("refuses every method but GET and HEAD, and sends a missing address to the 404 page", () => {
    expect(routes[0]).toMatchObject({ status: 405, headers: { Allow: "GET, HEAD" } })
    expect(routes[0].methods).toEqual(["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"])
    // After the filesystem misses, and again on any error, so the host never shows its own page.
    const missing = { src: "/.*", dest: "/404", status: 404 }
    expect(routes.slice(-4)).toEqual([{ handle: "filesystem" }, missing, { handle: "error" }, missing])
  })

  it("fails without a 404 page", () => {
    expect(() => vercelConfig(headers, PAGES.slice(0, 2))).toThrow("404.html")
  })
})
