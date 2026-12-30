// The verdicts the UI shows (task 15, D-152). `data/verdicts.json` is written by
// `scripts/ui_data.py`, which runs the engine over the committed emails. The engine's models are in
// `src/litir/verdict.py`; every field whose text comes from the email is already defanged there.
// The types below follow those models field for field.
import data from "@/data/verdicts.json"

import type { VerdictLabel } from "@/components/verdict-badge"
import { isTechnique, type Technique } from "@/lib/attack"

export type RuleHit = {
  rule_id: string
  name: string
  weight: number
  reason: string // one sentence that names the evidence
  attack_technique: Technique
}

export type AuthCheck = { result: "pass" | "fail" | "none" | "error"; detail: string }

export type IntelResult = {
  source: "urlhaus" | "virustotal"
  checked_at: string
  result: "listed" | "not listed" | "detected" | "no detections" | "not checked" | "error"
  detections: number | null
}

export type UrlFinding = {
  defanged_url: string
  visible_text: string | null
  text_href_mismatch: boolean
  shortener: boolean
  free_hosting: boolean
  intel: IntelResult[]
}

export type AttachmentFinding = {
  filename: string | null
  sha256: string
  declared_type: string | null
  real_type: string | null
  executable: boolean
  double_extension: boolean
  rtlo_filename: boolean
  type_mismatch: boolean
  macros: boolean
  yara_hits: string[]
  extracted_text_chars: number
  archive_entries: string[]
  encrypted_archive: boolean
  scan_incomplete: boolean
  intel: IntelResult[]
}

export type ParseLimit = "size" | "depth" | "parts"
export type IocKind = "url" | "domain" | "ip" | "sha256" | "email"
export type Ioc = { kind: IocKind; value: string; source_field: string }

export type Verdict = {
  message_id: string
  subject: string | null
  sent_at: string | null // ISO 8601, UTC
  analysed_at: string
  parse_limit: ParseLimit | null // set: nothing past the headers was read, so empty lists mean "not checked"
  score: number
  label: VerdictLabel
  rules_fired: RuleHit[]
  auth: { spf: AuthCheck; dkim: AuthCheck; dmarc: AuthCheck; arc: AuthCheck; receiver_header: string | null }
  sender: {
    from_address: string | null
    display_name: string | null
    reply_to: string | null
    return_path: string | null
    mismatches: string[]
    lookalike_of: string | null
    domain_age_days: number | null
  }
  urls: UrlFinding[]
  attachments: AttachmentFinding[]
  iocs: Ioc[]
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
const KINDS: readonly string[] = ["url", "domain", "ip", "sha256", "email"] satisfies IocKind[]
const LIMITS: readonly unknown[] = [null, "size", "depth", "parts"] satisfies (ParseLimit | null)[]
const AUTH = ["spf", "dkim", "dmarc", "arc"] as const
const RESULTS: readonly string[] = ["pass", "fail", "none", "error"] satisfies AuthCheck["result"][]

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
    if (!LIMITS.includes(v.parse_limit)) throw new Error(`${at}: bad parse_limit`)
    if (typeof v.sender !== "object" || v.sender === null) throw new Error(`${at}: no sender`)
    if (!Array.isArray(v.sender.mismatches)) throw new Error(`${at}: no sender mismatches`)
    for (const key of ["rules_fired", "urls", "attachments", "iocs"] as const) {
      if (!Array.isArray(v[key])) throw new Error(`${at}: ${key} is not a list`)
    }
    for (const hit of v.rules_fired) {
      if (!Number.isInteger(hit.weight) || !hit.name || !hit.reason) throw new Error(`${at}: bad rule hit`)
      if (!isTechnique(hit.attack_technique)) throw new Error(`${at}: unknown ATT&CK technique`)
    }
    for (const file of v.attachments) {
      for (const key of ["executable", "double_extension", "rtlo_filename"] as const) {
        if (typeof file[key] !== "boolean") throw new Error(`${at}: bad attachment ${key}`)
      }
    }
    for (const key of AUTH) {
      if (!RESULTS.includes(v.auth?.[key]?.result)) throw new Error(`${at}: bad ${key} result`)
    }
    for (const ioc of v.iocs) {
      if (!KINDS.includes(ioc.kind) || typeof ioc.value !== "string") throw new Error(`${at}: bad indicator`)
    }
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
