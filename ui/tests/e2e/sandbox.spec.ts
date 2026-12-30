// Task 16's check: an email that tries to run a script and load a remote image does neither.
//
// The body here is hostile and has NOT been through nh3 (layer 1, tested by pytest), so these
// tests prove the other layers on their own: the iframe's empty sandbox (layer 2), the frame's
// Content Security Policy (layer 3) and, since the static demo (task 18), the page's own CSP from
// headers.json (layer 4), which a srcdoc frame inherits. A control test first shows the same body
// does run and load with all three off, so a pass below means "blocked", not "the test could not
// see it".
import { expect, test, type BrowserContext, type Page } from "@playwright/test"

import data from "../../data/verdicts.json"
import { FRAME_SANDBOX, frameDocument } from "../../lib/body"

const HOSTILE = `
<meta http-equiv="refresh" content="0;url=https://login.example.test/refresh">
<p>Your account is locked.</p>
<script>parent.postMessage("script ran", "*")</script>
<img src="x" onerror="parent.postMessage('event handler ran', '*')">
<img src="https://tracker.example.test/pixel.gif" alt="">
<form action="https://login.example.test/" id="f"><input name="password" value="x"></form>
<script>document.getElementById("f").submit()</script>`

// Everything the frame tries: messages its scripts post to the page, and requests to any host
// that is not the app. Outside requests are answered by a stub, so nothing leaves this machine.
async function watch(page: Page, context: BrowserContext) {
  const outside: string[] = []
  await context.route(
    (url) => url.hostname !== "localhost",
    (route) => {
      outside.push(route.request().url())
      return route.fulfill({ status: 204 })
    },
  )
  await page.addInitScript(() => {
    const seen: unknown[] = ((window as unknown as { seen: unknown[] }).seen = [])
    window.addEventListener("message", (event) => seen.push(event.data))
  })
  const messages = () => page.evaluate(() => (window as unknown as { seen: unknown[] }).seen)
  return { outside, messages }
}

// A bare page with one iframe, to test a layer without the app around it. The page comes without
// its CSP header unless `pageCsp`, since a srcdoc frame inherits the page's policy.
async function frame(page: Page, html: string, sandbox: string | null, pageCsp = false) {
  if (!pageCsp) {
    await page.route("**/tokens", async (route) => {
      const response = await route.fetch()
      const headers = { ...response.headers() }
      delete headers["content-security-policy"]
      await route.fulfill({ response, headers })
    })
  }
  await page.goto("/tokens") // any page of the app: the frame then has the app's origin to aim at
  await page.evaluate(
    ([html, sandbox]) => {
      const iframe = document.createElement("iframe")
      if (sandbox !== null) iframe.setAttribute("sandbox", sandbox)
      iframe.srcdoc = html as string
      document.body.append(iframe)
    },
    [html, sandbox],
  )
  await page.waitForTimeout(1000) // time for a script, an image or a form post to happen
}

test.describe("the email view", () => {
  test.skip(({ isMobile }) => isMobile, "the frame behaves the same at any size")

  test("control: with no sandbox and no CSP at all, the body runs and loads", async ({ page, context }) => {
    const { outside, messages } = await watch(page, context)
    await frame(page, frameDocument(HOSTILE, null), null)
    expect(await messages()).toContain("script ran")
    expect(outside).toContain("https://tracker.example.test/pixel.gif")
  })

  test("layer 2 alone: the sandbox stops every script, the form and the refresh", async ({ page, context }) => {
    const { outside, messages } = await watch(page, context)
    await frame(page, frameDocument(HOSTILE, null), FRAME_SANDBOX)
    expect(await messages()).toEqual([])
    expect(outside.filter((url) => url.includes("login."))).toEqual([])
    // The sandbox does not stop images. That is the CSP's job, tested next.
    expect(outside).toContain("https://tracker.example.test/pixel.gif")
  })

  test("layer 3 alone: the CSP stops every script and every load, not a refresh", async ({ page, context }) => {
    const { outside, messages } = await watch(page, context)
    await frame(page, frameDocument(HOSTILE), null)
    expect(await messages()).toEqual([])
    // A CSP controls what a page loads, not where the frame goes: the meta refresh still takes
    // the frame to the phishing page. The sandbox stops that, and nh3 removes the tag first.
    expect(outside).toEqual(["https://login.example.test/refresh"])
  })

  test("layer 4 alone: the page's CSP stops every script, every load and the refresh", async ({ page, context }) => {
    const { outside, messages } = await watch(page, context)
    await frame(page, frameDocument(HOSTILE, null), null, true)
    // The page allows only its own inline scripts, by their hashes (scripts/csp.mjs, task 19), and
    // the frame inherits that list, so a script or event handler in the email does not run.
    expect(await messages()).toEqual([])
    // Its default-src 'none' also covers frame-src, so the frame cannot be sent anywhere: the
    // refresh the frame's own CSP let through is stopped here.
    expect(outside).toEqual([])
  })

  test("in the app: a hostile body runs nothing and loads nothing", async ({ page, context }) => {
    const { outside, messages } = await watch(page, context)
    const id = data[0].message_id
    // Serve the hostile body in place of the cleaned one, as if layer 1 had missed everything.
    await page.route(`**/bodies/${id}.json`, (route) =>
      route.fulfill({ json: { html: HOSTILE, text: null, remote_images: 1, cut: false } }),
    )
    await page.goto(`/email/${id}`)
    const iframe = page.locator("iframe")
    await expect(iframe).toHaveAttribute("sandbox", "")
    await expect(page.frameLocator("iframe").getByText("Your account is locked.")).toBeVisible()
    await page.waitForTimeout(1000)
    expect(await messages()).toEqual([])
    expect(outside).toEqual([])
  })
})
