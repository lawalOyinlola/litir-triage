// The verdicts the UI shows (task 15, D-152). `data/verdicts.json` is written by
// `scripts/ui_data.py`, which runs the engine over the committed emails. The engine's models are in
// `src/litir/verdict.py`; every field whose text comes from the email is already defanged there.
// The types below cover what the UI reads so far; tasks 16 and 17 add the rest.
import data from "@/data/verdicts.json"

import type { VerdictLabel } from "@/components/verdict-badge"

export type Verdict = {
  message_id: string
  subject: string | null
  sent_at: string | null // ISO 8601, UTC
  analysed_at: string
  score: number
  label: VerdictLabel
  sender: { from_address: string | null; display_name: string | null }
}

// One row of the triage list: only what the list needs, so the page does not ship every verdict
// in full to the browser.
export type Row = {
  id: string
  label: VerdictLabel
  sender: string
  address: string | null // defanged, for the search
  subject: string | null
  date: string | null // already formatted, in UTC
  futureDate: boolean
}

const LABELS: readonly string[] = ["clean", "suspicious", "phishing"] satisfies VerdictLabel[]

// The JSON is checked when the app is built, so a file that does not match fails the build
// instead of showing a wrong stamp.
export function checkVerdicts(input: unknown): Verdict[] {
  if (!Array.isArray(input)) throw new Error("verdicts.json: not a list")
  return input.map((v, n) => {
    const at = `verdicts.json[${n}]`
    if (typeof v !== "object" || v === null) throw new Error(`${at}: not an object`)
    if (!/^[0-9a-f]{64}$/.test(v.message_id)) throw new Error(`${at}: message_id is not a SHA-256`)
    if (!LABELS.includes(v.label)) throw new Error(`${at}: unknown label`)
    if (!Number.isInteger(v.score) || v.score < 0 || v.score > 100) throw new Error(`${at}: bad score`)
    for (const key of ["subject", "sent_at"] as const) {
      if (v[key] !== null && typeof v[key] !== "string") throw new Error(`${at}: bad ${key}`)
    }
    if (v.sent_at !== null && Number.isNaN(Date.parse(v.sent_at))) throw new Error(`${at}: bad sent_at`)
    if (Number.isNaN(Date.parse(v.analysed_at))) throw new Error(`${at}: bad analysed_at`)
    if (typeof v.sender !== "object" || v.sender === null) throw new Error(`${at}: no sender`)
    return v as Verdict
  })
}

// Newest first by the Date header; emails without one go last. Equal dates keep a fixed order.
export function byDate(a: Verdict, b: Verdict): number {
  if (a.sent_at !== b.sent_at) {
    if (a.sent_at === null) return 1
    if (b.sent_at === null) return -1
    return Date.parse(b.sent_at) - Date.parse(a.sent_at)
  }
  return a.message_id < b.message_id ? -1 : 1
}

// Fixed dates in UTC, never "2 hours ago": the demo is built ahead of time, so a relative time
// would be wrong by the time anyone reads it, and the server and the browser would disagree.
const day = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" })
const full = new Intl.DateTimeFormat("en-GB", {
  weekday: "short",
  day: "numeric",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
  timeZone: "UTC",
})

export const formatDay = (iso: string) => day.format(new Date(iso))
export const formatFull = (iso: string) => `${full.format(new Date(iso))} UTC`

// The sender writes the Date header, so it can be later than the moment the engine read the email.
export const isFuture = (v: Verdict) => v.sent_at !== null && Date.parse(v.sent_at) > Date.parse(v.analysed_at)

export const senderName = (v: Verdict) => v.sender.display_name || v.sender.from_address || "Unknown sender"

export function toRow(v: Verdict): Row {
  return {
    id: v.message_id,
    label: v.label,
    sender: senderName(v),
    address: v.sender.from_address,
    subject: v.subject,
    date: v.sent_at && formatDay(v.sent_at),
    futureDate: isFuture(v),
  }
}

export const verdicts: Verdict[] = checkVerdicts(data).sort(byDate)

export function findVerdict(id: string): Verdict | undefined {
  return verdicts.find((v) => v.message_id === id)
}
