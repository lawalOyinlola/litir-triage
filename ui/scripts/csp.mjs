// The page CSP without 'unsafe-inline' (task 19, D-156). Next.js writes inline scripts into
// each page of the static export, different on each page, and a static page cannot carry a
// nonce. So each HTML page gets the base policy from headers.json with the SHA-256 hash of each
// of its own inline scripts added to script-src. Any other inline script, such as one in an
// email that the frame inherits this policy into, matches no hash and does not run.
//
// Used by serve-static.mjs for every HTML response; the host's config at task 20 is written
// from the same function.
import { createHash } from "node:crypto"

// A script element without a src: its text runs inline. Script text is raw text in HTML, so the
// characters between the tags are exactly what the browser hashes.
const INLINE_SCRIPT = /<script(?![^>]*\ssrc=)[^>]*>([\s\S]*?)<\/script>/gi

export function inlineScriptHashes(html) {
  const hashes = new Set()
  for (const [, body] of html.matchAll(INLINE_SCRIPT)) {
    if (body) hashes.add(`'sha256-${createHash("sha256").update(body, "utf8").digest("base64")}'`)
  }
  return [...hashes]
}

// The base policy with the page's hashes added to its script-src directive.
export function pageCsp(baseCsp, html) {
  const hashes = inlineScriptHashes(html)
  if (hashes.length === 0) return baseCsp
  return baseCsp
    .split(";")
    .map((directive) => {
      const trimmed = directive.trim()
      return trimmed.startsWith("script-src ") ? `${trimmed} ${hashes.join(" ")}` : trimmed
    })
    .join("; ")
}
