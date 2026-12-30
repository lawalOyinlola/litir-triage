// The edges of the screen: a long search, a body that fails to load, a link to no email, and the
// keyboard focus ring.
import { expect, test } from "@playwright/test"

import data from "../../data/verdicts.json"

// An HTML email with a line of its own to look for once it loads.
const locked = data.find((v) => v.subject === "Your account is locked")!.message_id

test("a long search is cut with an ellipsis and never widens the list", async ({ page }) => {
  await page.goto("/")
  const search = page.getByRole("searchbox", { name: "Search reported emails" })
  await search.fill("x".repeat(300))
  await expect(search).toHaveValue("x".repeat(100)) // the box keeps 100 characters

  const shown = page.getByTitle("x".repeat(100))
  await expect(shown).toBeVisible()
  const cut = await shown.evaluate((el) => el.scrollWidth > el.clientWidth)
  expect(cut).toBe(true) // the text is longer than its box, so the ellipsis shows
  const wide = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)
  expect(wide).toBe(false) // and the page does not scroll sideways
})

test("a body that fails to load says so, and Try again loads it", async ({ page }) => {
  let fail = true
  await page.route("**/bodies/*.json", (route) => (fail ? route.fulfill({ status: 500 }) : route.fallback()))
  await page.goto(`/email/${locked}`)
  const failed = page.getByRole("alert").filter({ hasText: "could not be loaded" }) // Next.js has its own alert too
  await expect(failed).toBeVisible()

  fail = false
  await page.getByRole("button", { name: "Try again" }).click()
  // The email itself, inside its frame: not the label row, a loading block or the error again.
  await expect(page.frameLocator("iframe").locator("body")).toContainText("abuse policy")
  await expect(failed).toBeHidden()
})

// The static export (task 18) builds a page for each email and nothing else, so a link to no email
// is a real 404 from the host, not a 200 with a "not found" page streamed into it.
test("a link to no email gets a 404 and a way back", async ({ page }) => {
  const response = await page.goto(`/email/${"0".repeat(64)}`)
  expect(response?.status()).toBe(404)
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("There is no page at this address")
  await page.getByRole("main").getByRole("link", { name: "Reported emails" }).click()
  await expect(page).toHaveURL("/")
})

test("keyboard focus shows a 2px ring", async ({ page, isMobile }) => {
  test.skip(isMobile, "a phone has no Tab key")
  await page.goto("/")
  await page.keyboard.press("Tab") // the mark and name: the first stop
  const ring = await page.evaluate(() => {
    const style = getComputedStyle(document.activeElement!)
    return [style.outlineStyle, style.outlineWidth]
  })
  expect(ring).toEqual(["solid", "2px"])

  await page.getByRole("list").getByRole("link").first().focus()
  const offset = await page.evaluate(() => getComputedStyle(document.activeElement!).outlineOffset)
  expect(offset).toBe("-2px") // inside the row, so the list cannot clip it
})

test("an address with no page gets a 404 and a way back", async ({ page }) => {
  const response = await page.goto("/no/such/page")
  expect(response?.status()).toBe(404)
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("There is no page at this address")
  await expect(page.getByRole("searchbox")).toHaveCount(0) // no list here to search
  await page.getByRole("main").getByRole("link", { name: "Reported emails" }).click()
  await expect(page).toHaveURL("/")
})
