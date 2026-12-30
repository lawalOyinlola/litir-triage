// The top bar's search: which rows it keeps.
import { describe, expect, test } from "vitest"

import { matches } from "@/lib/search"
import type { Row } from "@/lib/verdicts"

const row: Row = {
  id: "x",
  label: "phishing",
  sender: "Billing Team",
  address: "billing[@]example[.]com",
  subject: "Your Statement is ready",
  date: null,
  futureDate: false,
}

describe("search", () => {
  test("an empty query keeps every row", () => {
    expect(matches(row, "")).toBe(true)
    expect(matches(row, "   ")).toBe(true)
  })

  test("finds the sender, the subject and the address, in any case", () => {
    expect(matches(row, "billing team")).toBe(true)
    expect(matches(row, "STATEMENT")).toBe(true)
    expect(matches(row, "billing@")).toBe(true)
  })

  test("finds a defanged address as a person types it", () => {
    expect(matches(row, "example.com")).toBe(true)
    expect(matches(row, "billing[@]example[.]com")).toBe(true)
  })

  test("every word must match, in any order", () => {
    expect(matches(row, "ready billing")).toBe(true)
    expect(matches(row, "ready invoice")).toBe(false)
  })

  test("a row with no subject or address still matches on its sender", () => {
    expect(matches({ ...row, subject: null, address: null }, "billing")).toBe(true)
    expect(matches({ ...row, subject: null, address: null }, "statement")).toBe(false)
  })
})
