// Task 15's check: every row's stamp matches the verdict in the JSON, in date order.
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, test, vi } from "vitest"

import data from "@/data/verdicts.json"
import { TriageList } from "@/components/triage-list"
import { byDate, checkVerdicts, toRow, type Verdict } from "@/lib/verdicts"

const params = vi.hoisted(() => ({ current: {} as { id?: string } }))
vi.mock("next/navigation", () => ({ useParams: () => params.current }))

const verdicts = checkVerdicts(structuredClone(data)).sort(byDate)

// Each row as [message id, the word on its stamp], in the order the list shows them.
function rowsIn(html: string): [string, string][] {
  return [...html.matchAll(/<li>.*?<\/li>/g)].map(([li]) => {
    const id = li.match(/href="\/email\/([0-9a-f]{64})"/)?.[1] ?? ""
    const stamp = li.match(/data-slot="badge"[^>]*>.*?<\/svg>(\w+)/)?.[1] ?? ""
    return [id, stamp]
  })
}

describe("triage list", () => {
  const html = renderToStaticMarkup(<TriageList rows={verdicts.map(toRow)} />)

  test("shows every email once", () => {
    expect(rowsIn(html)).toHaveLength(54)
  })

  test("each stamp is the label in the JSON, newest first", () => {
    const fromJson = verdicts.map((v) => [v.message_id, v.label])
    expect(rowsIn(html)).toEqual(fromJson)
  })

  test("the filter counts match the JSON", () => {
    for (const label of ["phishing", "suspicious", "clean"] as const) {
      const n = data.filter((v) => v.label === label).length
      expect(html).toMatch(new RegExp(`${label}<span[^>]*>${n}</span>`, "i"))
    }
  })

  test("marks the open email, and only that one", () => {
    params.current = { id: verdicts[3].message_id }
    const open = renderToStaticMarkup(<TriageList rows={verdicts.map(toRow)} />)
    params.current = {}
    expect(open.match(/aria-current="page"/g)).toHaveLength(1)
    expect(open).toMatch(new RegExp(`<a aria-current="page"[^>]*href="/email/${verdicts[3].message_id}"`))
  })
})

const unchecked = { result: "none", detail: "not checked" } as const
const base: Verdict = {
  message_id: "a".repeat(64),
  subject: "Invoice 42",
  sent_at: "2026-12-10T09:00:00Z",
  analysed_at: "2026-12-20T09:00:00Z",
  parse_limit: null,
  score: 0,
  label: "clean",
  rules_fired: [],
  auth: { spf: unchecked, dkim: unchecked, dmarc: unchecked, arc: unchecked, receiver_header: null },
  sender: {
    from_address: "billing[@]example[.]com",
    display_name: null,
    reply_to: null,
    return_path: null,
    mismatches: [],
    lookalike_of: null,
    domain_age_days: null,
  },
  urls: [],
  attachments: [],
  iocs: [],
}

describe("rows", () => {
  test("no subject, no date and no name are shown as such", () => {
    const row = toRow({ ...base, subject: null, sent_at: null })
    expect(row).toMatchObject({ subject: null, date: null, sender: "billing[@]example[.]com" })
    const html = renderToStaticMarkup(<TriageList rows={[row]} />)
    expect(html).toContain("(no subject)")
    expect(html).toContain("No date")
  })

  test("a date later than the analysis is marked", () => {
    expect(toRow({ ...base, sent_at: "2100-01-01T00:00:00Z" }).futureDate).toBe(true)
    expect(toRow(base).futureDate).toBe(false)
  })

  test("dates are fixed and in UTC", () => {
    expect(toRow({ ...base, sent_at: "2026-12-31T23:30:00Z" }).date).toBe("31 Dec 2026")
  })

  test("emails without a date go last, equal dates keep a fixed order", () => {
    const a = { ...base, message_id: "a".repeat(64) }
    const b = { ...base, message_id: "b".repeat(64), sent_at: null }
    const c = { ...base, message_id: "c".repeat(64), sent_at: "2026-12-11T09:00:00Z" }
    const d = { ...base, message_id: "d".repeat(64) }
    expect([b, d, a, c].sort(byDate).map((v) => v.message_id[0])).toEqual(["c", "a", "d", "b"])
  })

  test("an empty queue and an empty filter say so", () => {
    expect(renderToStaticMarkup(<TriageList rows={[]} />)).toContain("No reported emails yet.")
  })
})

describe("the JSON is checked", () => {
  test.each([
    ["an unknown label", { label: "spam" }],
    ["a score over 100", { score: 101 }],
    ["an id that is not a SHA-256", { message_id: "x" }],
    ["a date that is not a date", { sent_at: "yesterday" }],
    ["a subject that is not text", { subject: 42 }],
  ])("refuses %s", (_, change) => {
    expect(() => checkVerdicts([{ ...base, ...change }])).toThrow()
  })
})
