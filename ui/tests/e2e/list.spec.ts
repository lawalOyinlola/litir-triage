// A first, plain test: the triage list opens an email (task 15's screen, in a real browser).
import { expect, test } from "@playwright/test"

test("the list opens an email and the pane shows it", async ({ page, isMobile }) => {
  await page.goto("/")
  await page.getByRole("radio", { name: /Phishing/ }).click()
  const first = page.getByRole("list").getByRole("link").first()
  const subject = await first.locator("span[dir=auto]").nth(1).textContent() // sender, then subject
  await first.click()

  await expect(page).toHaveURL(/\/email\/[0-9a-f]{64}$/)
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(subject!)
  if (isMobile) {
    // A phone shows one pane at a time: the list is gone until Back.
    await expect(page.getByRole("heading", { name: "Reported emails" })).toBeHidden()
    await page.getByRole("link", { name: "Reported emails" }).click()
    await expect(page).toHaveURL("/")
  } else {
    await expect(page.locator('a[aria-current="page"]')).toContainText(subject!)
  }
})

test("the search narrows the list, and Escape brings it back", async ({ page }) => {
  await page.goto("/")
  const rows = page.getByRole("list").getByRole("link")
  await expect(rows).toHaveCount(54)

  // The shortcut, from anywhere but a field. The static page shows the list before React has
  // hydrated and listens for keys, so the first press can come too early: press until it works.
  const search = page.getByRole("searchbox", { name: "Search reported emails" })
  await expect(async () => {
    await page.keyboard.press("/")
    await expect(search).toBeFocused({ timeout: 500 })
  }).toPass()

  await search.fill("okoro") // three emails from Femi Okoro
  await expect(rows).toHaveCount(3)
  await expect(page.getByRole("radio", { name: /All/ })).toContainText("3")

  await search.fill("example.com") // a defanged address, typed as a person would
  await expect(rows).toHaveCount(19)

  await search.fill("zzzz")
  await expect(page.getByText(/No emails match/)).toBeVisible()
  await page.getByRole("button", { name: "Clear the search" }).click()
  await expect(rows).toHaveCount(54)

  await search.fill("okoro")
  await search.press("Escape")
  await expect(search).toHaveValue("")
  await expect(rows).toHaveCount(54)
})
