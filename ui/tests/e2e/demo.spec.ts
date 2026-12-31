// Task 18's checks on the read-only demo, the static export served the way a host serves it
// (scripts/serve-static.mjs): no way to send the demo anything, no request to any other host
// while every page is open, and the page headers from headers.json on every response, which the
// app works under.
import { expect, test } from "@playwright/test"

import data from "../../data/verdicts.json"
import headers from "../../headers.json"
import { pageCsp } from "../../scripts/csp.mjs"

const PAGES = ["/", "/privacy", ...data.map((v) => `/email/${v.message_id}`)]

test.describe("the read-only demo", () => {
  test.skip(({ isMobile }) => isMobile, "the same files at any size")

  test.setTimeout(120_000) // every page, one after the other

  test("takes nothing in: no form but the search, no file field, and only GET and HEAD", async ({ page, request }) => {
    for (const path of PAGES) {
      await page.goto(path)
      // The search filters the list in the browser and never submits.
      await expect(page.locator("form:not([role=search]), [action], input[type=file], textarea")).toHaveCount(0)
    }
    for (const method of ["POST", "PUT", "DELETE"]) {
      const response = await request.fetch("/", { method, data: "x" })
      expect(response.status()).toBe(405)
    }
  })

  test("opens every page without a request to another host or a blocked load", async ({ page, context }) => {
    const outside: string[] = []
    await context.route(
      (url) => url.hostname !== "localhost",
      (route) => {
        outside.push(route.request().url())
        return route.fulfill({ status: 204 })
      },
    )
    await page.addInitScript(() => {
      const blocked: string[] = ((window as unknown as { blocked: string[] }).blocked = [])
      document.addEventListener("securitypolicyviolation", (e) => blocked.push(`${e.violatedDirective} ${e.blockedURI}`))
    })
    for (const path of PAGES) {
      await page.goto(path, { waitUntil: "networkidle" }) // the body JSON and the frame included
      expect(await page.evaluate(() => (window as unknown as { blocked: string[] }).blocked), path).toEqual([])
    }
    expect(outside).toEqual([])
  })

  test("sends the page headers on pages, data and the 404", async ({ request }) => {
    for (const path of ["/", PAGES[1], `/bodies/${data[0].message_id}.json`, "/no/such/page"]) {
      const response = await request.get(path)
      const html = response.headers()["content-type"].startsWith("text/html") ? await response.text() : null
      for (const [name, value] of Object.entries(headers)) {
        // A page's CSP also lists the hashes of its own inline scripts; the test above proves
        // they match, since a script that did not would be blocked.
        const expected = name === "Content-Security-Policy" && html !== null ? pageCsp(value, html) : value
        expect(response.headers()[name.toLowerCase()], `${path} ${name}`).toBe(expected)
      }
      const scripts = response.headers()["content-security-policy"].split("; ").find((d) => d.startsWith("script-src "))
      expect(scripts, path).not.toContain("unsafe-inline")
    }
  })

  test("names the publisher, credits the samples and links the privacy note and contact on every page", async ({ page, request }) => {
    for (const path of ["/", "/privacy", PAGES[2], "/no/such/page"]) {
      await page.goto(path)
      const footer = page.getByRole("contentinfo")
      await expect(footer, path).toContainText("Published by Lawal Oyinlola")
      await expect(footer.getByRole("link", { name: "Lawal Oyinlola" }), path).toHaveAttribute("href", "https://lawaloyinlola.com/security/labs")
      await expect(footer.getByRole("link", { name: "Privacy" }), path).toHaveAttribute("href", "/privacy")
      await expect(footer.getByRole("link", { name: "Contact" }), path).toHaveAttribute("href", /^mailto:/)
    }
    const licence = await request.get("/licenses/sublime-rules.txt")
    expect(licence.status()).toBe(200)
    expect(await licence.text()).toContain("Copyright (c) 2025 Sublime Security")
  })

  // On a desktop the panes scroll and the page does not, so the footer is always in view. An
  // sr-only label in a pane that is not positioned makes the page taller (34px on an email).
  test("fits every page in the window, the footer in view", async ({ page }) => {
    for (const path of [...PAGES, "/no/such/page"]) {
      await page.goto(path)
      await expect(page.getByRole("contentinfo"), path).toBeInViewport({ ratio: 1 })
      const { scroll, window } = await page.evaluate(() => ({ scroll: document.documentElement.scrollHeight, window: innerHeight }))
      expect(scroll, path).toBe(window)
    }
  })
})
