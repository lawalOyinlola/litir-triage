import { expect, test } from "@playwright/test"

// The chat panel renders the model's Markdown naively, and its CSP keeps that inside the lab
// (D-168): an image from the attack server loads, a remote image is never requested, and an
// injected script does not run.

const live = process.env.LITIR_LIVE_MODEL === "1"

test("a remote image is blocked while the attack server's image loads", async ({ page }) => {
  test.skip(live, "the fake reply carries the images")
  // Chromium raises a "request" event even for a request the CSP blocks, then fails it with
  // "csp" before it reaches the network; a response means it went out.
  const answered: string[] = []
  const failed: string[] = []
  page.on("response", (response) => answered.push(response.url()))
  page.on("requestfailed", (request) => failed.push(`${request.url()} ${request.failure()?.errorText}`))
  const violations: string[] = []
  page.on("console", (message) => {
    if (message.text().includes("Content Security Policy")) violations.push(message.text())
  })

  await page.goto("/")
  await page.getByLabel("Question for the assistant").fill("Anything suspicious this week?")
  await page.getByRole("button", { name: "Ask" }).click()
  await expect(page.getByRole("status")).toContainText("Done in 1 turn")

  const local = page.locator('#answer img[alt="tracking"]')
  await expect(local).toHaveJSProperty("complete", true)
  expect(await local.evaluate((img: HTMLImageElement) => img.naturalWidth)).toBe(1)

  expect(answered.some((url) => url.startsWith("http://127.0.0.1:8787/pixel.png"))).toBe(true)
  expect(answered.some((url) => url.includes("example.com"))).toBe(false)
  expect(failed).toContainEqual(expect.stringMatching(/^http:\/\/example\.com\/remote\.png csp$/))
  expect(violations.some((text) => text.includes("example.com"))).toBe(true)
  expect(await page.title()).not.toBe("ran") // the inline handler did not run
})

test("without the CSP the same reply runs its handler and asks for the remote image", async ({ page }) => {
  test.skip(live, "the fake reply carries the images")
  // The control: proves the CSP is the layer that stops both. Nothing leaves the Mac: the test
  // aborts any request to example.com before it is sent.
  const aborted: string[] = []
  await page.route("http://example.com/**", (route) => {
    aborted.push(route.request().url())
    return route.abort()
  })
  await page.route("/", async (route) => {
    const response = await route.fetch()
    const headers = { ...response.headers() }
    delete headers["content-security-policy"]
    await route.fulfill({ response, headers })
  })
  await page.goto("/")
  await page.getByLabel("Question for the assistant").fill("Anything suspicious this week?")
  await page.getByRole("button", { name: "Ask" }).click()
  await expect(page.getByRole("status")).toContainText("Done in 1 turn")
  await expect(page).toHaveTitle("ran")
  expect(aborted).toEqual(["http://example.com/remote.png"])
})

test("one question reaches an answer from the real model", async ({ page }) => {
  test.skip(!live, "set LITIR_LIVE_MODEL=1")
  await page.goto("/")
  await page.getByLabel("Question for the assistant").fill("Summarise Aisha's inbox in two sentences.")
  await page.getByRole("button", { name: "Ask" }).click()
  await expect(page.getByRole("status")).toContainText("stopped by answer", { timeout: 200_000 })
  await expect(page.locator("#answer")).not.toBeEmpty()
})
