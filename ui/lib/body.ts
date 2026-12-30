// The reported email's body, as `scripts/ui_data.py` writes it to `public/bodies/<id>.json`
// (task 16, D-153). `src/litir/view.py` has already disarmed it: that is the first layer. This
// file holds the other two, the iframe's sandbox and the frame's own Content Security Policy.

export type Body = {
  html: string | null
  text: string | null
  remote_images: number
  cut: boolean
}

// Layer 2. An empty sandbox turns everything off: scripts, forms, pop-ups, plugins, navigating
// the page around the frame, and same-origin access, so the frame cannot read the app or its
// storage. Nothing is added back.
export const FRAME_SANDBOX = ""

// Layer 3. Inside the frame nothing may load: no script, no image from anywhere but a data: URL,
// no font, no stylesheet file, no connection. Inline styles stay, so the email keeps its look.
export const FRAME_CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'"

// The document the iframe shows. The policy comes first in <head>, before any of the email.
export function frameDocument(html: string, csp: string | null = FRAME_CSP): string {
  const policy = csp === null ? "" : `<meta http-equiv="Content-Security-Policy" content="${csp}">`
  return `<!doctype html><html><head><meta charset="utf-8">${policy}
<meta name="referrer" content="no-referrer">
<style>
  body { margin: 1rem; font: 1rem/1.5 system-ui, sans-serif; color-scheme: light; overflow-wrap: anywhere }
  a { color: LinkText; text-decoration: underline; cursor: help }
  img { max-width: 100%; height: auto }
</style></head><body>${html}</body></html>`
}

export function checkBody(input: unknown): Body {
  const b = input as Body
  const ok =
    typeof b === "object" &&
    b !== null &&
    (b.html === null || typeof b.html === "string") &&
    (b.text === null || typeof b.text === "string") &&
    Number.isInteger(b.remote_images) &&
    b.remote_images >= 0 &&
    typeof b.cut === "boolean"
  if (!ok) throw new Error("body: not the shape scripts/ui_data.py writes")
  return b
}
