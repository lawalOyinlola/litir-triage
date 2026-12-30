// Task 17 in a real browser: Copy gives the defanged value, and a check opens from the keyboard.
import { expect, test } from "@playwright/test"

import data from "../../data/verdicts.json"

const locked = data.find((v) => v.subject === "Your account is locked")!

test.describe("the evidence panels", () => {
  test.skip(({ isMobile }) => isMobile, "keyboard and clipboard, on desktop")

  test("Copy, pressed from the keyboard, puts the defanged value on the clipboard", async ({ page, context }) => {
    await context.grantPermissions(["clipboard-read", "clipboard-write"])
    await page.goto(`/email/${locked.message_id}`)
    const url = locked.iocs.find((i) => i.kind === "url")!.value // hxxps[://]bit[.]ly/...

    // The static page shows the button before React has hydrated it, so an early press does
    // nothing: press until it reports the copy.
    await expect(async () => {
      await page.getByRole("button", { name: `Copy: ${url}` }).focus()
      await page.keyboard.press("Enter")
      await expect(page.getByRole("button", { name: `Copied: ${url}` })).toBeVisible({ timeout: 500 })
    }).toPass()
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(url)

    await page.getByRole("button", { name: "Copy all" }).click()
    const all = await page.evaluate(() => navigator.clipboard.readText())
    expect(all.split("\n")).toEqual(locked.iocs.map((i) => `${i.kind}\t${i.value}`))
    expect(all).not.toMatch(/https?:\/\//)
  })

  test("an area's Details open with Enter and show each link's defanged target", async ({ page }) => {
    await page.goto(`/email/${locked.message_id}`)
    const area = page.getByRole("region", { name: "Links", exact: true })
    await area.locator("summary").focus()
    await page.keyboard.press("Enter")
    await expect(area.locator("details")).toHaveJSProperty("open", true)
    await expect(area.locator("details")).toContainText(locked.urls[0].defanged_url)
  })
})
