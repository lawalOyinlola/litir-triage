// scripts/csp.mjs: each page's CSP lists the hashes of its own inline scripts, so the page CSP
// needs no 'unsafe-inline' (task 19).
import { createHash } from "node:crypto"

import { describe, expect, it } from "vitest"

import headers from "@/headers.json"
import { inlineScriptHashes, pageCsp } from "@/scripts/csp.mjs"

const hash = (body: string) => `'sha256-${createHash("sha256").update(body, "utf8").digest("base64")}'`
const BASE = headers["Content-Security-Policy"]

describe("inlineScriptHashes", () => {
  it("hashes each inline script body once, and skips scripts loaded from a file", () => {
    const html = `<script>a()</script><script id="_R_">b()</script><script src="/x.js"></script><script>a()</script>`
    expect(inlineScriptHashes(html)).toEqual([hash("a()"), hash("b()")])
  })

  it("skips an empty script", () => {
    expect(inlineScriptHashes(`<script></script>`)).toEqual([])
  })
})

describe("pageCsp", () => {
  it("starts from a base CSP without 'unsafe-inline' for scripts", () => {
    expect(BASE).toContain("script-src 'self';")
  })

  it("adds the hashes to script-src and changes no other directive", () => {
    const csp = pageCsp(BASE, `<script>a()</script>`)
    expect(csp.split("; ")).toEqual(BASE.split("; ").map((d) => (d.startsWith("script-src ") ? `${d} ${hash("a()")}` : d)))
  })

  it("leaves the base CSP as it is for a page with no inline script", () => {
    expect(pageCsp(BASE, `<p>no scripts</p>`)).toBe(BASE)
  })
})
