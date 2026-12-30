import { ChevronRight } from "lucide-react"
import type { ReactNode } from "react"

import { Reason } from "@/components/reasons"
import type { AttachmentFinding, AuthCheck, IntelResult, ParseLimit, RuleHit, UrlFinding, Verdict } from "@/lib/verdicts"
import { cn } from "@/lib/utils"

// The evidence by area (task 17, D-154): one bordered grid, two columns on a wide screen, with a
// cell each for Sender, Links, Attachments and Authentication. Each fired rule sits in its area's
// cell (by its id: "sender-...", "url-...", "attachment-..."), so a reason and the check behind it
// are read together, and a cell that fired a rule on a risky email carries its verdict's wash.
// The full check is behind "Details", a native disclosure, closed. The Links details are also the
// keyboard's way to every link target, which the email frame shows only on hover (PR #16 review).
type Area = { id: string; title: string; prefix: string; summary: string; details: ReactNode }

const WASH: Record<Verdict["label"], string> = {
  phishing: "bg-verdict-phishing/8",
  suspicious: "bg-verdict-suspicious/8",
  clean: "",
}

// Past a parser limit nothing after the headers was read, so no links and no files is not a
// finding (PR #17 review): the Links and Attachments cells say "Not checked" and why.
const LIMIT: Record<ParseLimit, string> = {
  size: "the email is over 25 MB",
  depth: "the email nests messages more than 10 deep",
  parts: "the email has more than 200 MIME parts",
}

function Unread({ what, limit }: { what: string; limit: ParseLimit }) {
  return <None>{`Not checked: ${LIMIT[limit]}, so the parser stopped before its ${what}.`}</None>
}

export function Checks({ verdict }: { verdict: Verdict }) {
  const limit = verdict.parse_limit
  const areas: Area[] = [
    { id: "sender", title: "Sender", prefix: "sender-", summary: senderSummary(verdict.sender), details: <Sender sender={verdict.sender} /> },
    {
      id: "links",
      title: "Links",
      prefix: "url-",
      summary: limit ? "Not checked" : linksSummary(verdict.urls),
      details: limit ? <Unread what="links" limit={limit} /> : <Links urls={verdict.urls} />,
    },
    {
      id: "attachments",
      title: "Attachments",
      prefix: "attachment-",
      summary: limit ? "Not checked" : attachmentsSummary(verdict.attachments),
      details: limit ? <Unread what="attachments" limit={limit} /> : <Attachments files={verdict.attachments} />,
    },
    { id: "auth", title: "Authentication", prefix: "auth-", summary: authSummary(verdict.auth), details: <Authentication auth={verdict.auth} /> },
  ]
  const placed = (hit: RuleHit) => areas.some((a) => hit.rule_id.startsWith(a.prefix))
  const other = verdict.rules_fired.filter((hit) => !placed(hit)) // the message itself, such as a parse limit

  return (
    <section aria-labelledby="evidence" className="flex flex-col gap-3">
      <h2 id="evidence" className="text-base font-semibold">
        Evidence
      </h2>
      <div className="grid overflow-hidden rounded-lg border md:grid-cols-2">
        {other.length > 0 && (
          <Cell title="Message" id="message-rules" hits={other} wash={WASH[verdict.label]} className="md:col-span-2" />
        )}
        {areas.map((area, n) => {
          const hits = verdict.rules_fired.filter((hit) => hit.rule_id.startsWith(area.prefix))
          return (
            <Cell
              key={area.id}
              id={area.id}
              title={area.title}
              summary={area.summary}
              hits={hits}
              wash={hits.length > 0 ? WASH[verdict.label] : ""}
              className={cn(n % 2 === 0 && "md:border-r", n >= 2 && "md:border-b-0")}
            >
              {area.details}
            </Cell>
          )
        })}
      </div>
    </section>
  )
}

function Cell(props: {
  id: string
  title: string
  summary?: string
  hits: RuleHit[]
  wash: string
  className?: string
  children?: ReactNode
}) {
  const { id, title, summary, hits, wash, className, children } = props
  const weight = hits.reduce((sum, hit) => sum + hit.weight, 0)
  return (
    <section
      aria-labelledby={`area-${id}`}
      className={cn("flex flex-col gap-3 border-b p-4 last:border-b-0", wash, className)}
    >
      <div className="flex flex-col gap-0.5">
        <div className="flex items-baseline justify-between gap-3">
          <h3 id={`area-${id}`} className="font-semibold">
            {title}
          </h3>
          <span className={cn("shrink-0 text-sm tabular-nums", hits.length === 0 && "text-muted-foreground")}>
            {hits.length === 0 ? "No rule fired" : `${plural(hits.length, "rule")} · +${weight}`}
          </span>
        </div>
        {summary && <p className="text-sm break-words text-muted-foreground">{summary}</p>}
      </div>
      {hits.length > 0 && (
        <ul className="flex flex-col gap-3">
          {hits.map((hit) => (
            <Reason key={hit.rule_id} hit={hit} />
          ))}
        </ul>
      )}
      {children && (
        <details className="group">
          <summary className="flex w-fit cursor-pointer list-none items-center gap-1 rounded-sm text-sm font-medium text-primary [&::-webkit-details-marker]:hidden">
            <ChevronRight aria-hidden="true" className="size-4 group-open:rotate-90" />
            Details
            <span className="sr-only"> of {title.toLowerCase()}</span>
          </summary>
          <div className="pt-3 text-sm">{children}</div>
        </details>
      )}
    </section>
  )
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

// ---- Sender

function senderSummary(sender: Verdict["sender"]): string {
  if (sender.lookalike_of) return `Imitates ${sender.lookalike_of}`
  if (sender.mismatches.length > 0) {
    const more = sender.mismatches.length - 1
    return sender.mismatches[0] + (more > 0 ? ` (and ${more} more)` : "")
  }
  return "No mismatch found"
}

function Sender({ sender }: { sender: Verdict["sender"] }) {
  return (
    <Fields>
      <Field name="From">{mono(sender.from_address)}</Field>
      <Field name="Name">{sender.display_name ?? <None />}</Field>
      <Field name="Reply-To">{mono(sender.reply_to)}</Field>
      <Field name="Return-Path">{mono(sender.return_path)}</Field>
      <Field name="Imitates">{mono(sender.lookalike_of)}</Field>
      <Field name="Domain age">
        {sender.domain_age_days === null ? <None>Not known (no RDAP answer)</None> : plural(sender.domain_age_days, "day")}
      </Field>
      <Field name="Mismatches">
        {sender.mismatches.length === 0 ? (
          <None />
        ) : (
          <ul className="flex flex-col gap-1">
            {sender.mismatches.map((m) => (
              <li key={m}>{m}</li>
            ))}
          </ul>
        )}
      </Field>
    </Fields>
  )
}

// ---- Links

const linkFlags = (url: UrlFinding) =>
  [
    url.text_href_mismatch && "its text names a different address",
    url.shortener && "through a shortener",
    url.free_hosting && "on free hosting",
  ].filter((flag): flag is string => Boolean(flag))

function linksSummary(urls: UrlFinding[]): string {
  if (urls.length === 0) return "No links"
  const flagged = urls.filter((u) => linkFlags(u).length > 0).length
  return plural(urls.length, "link") + (flagged > 0 ? `, ${flagged} flagged` : ", none flagged")
}

function Links({ urls }: { urls: UrlFinding[] }) {
  if (urls.length === 0) return <None>This email has no links.</None>
  return (
    <ol className="flex flex-col gap-3">
      {urls.map((url, n) => (
        <li key={n} className="flex flex-col gap-0.5">
          <span className="text-xs text-muted-foreground">Link {n + 1}</span>
          <span className="font-mono break-all">{url.defanged_url}</span>
          {url.visible_text && (
            <span className="break-words text-muted-foreground">
              Shown as: <span dir="auto">{url.visible_text}</span>
            </span>
          )}
          <Flags flags={linkFlags(url)} />
          <Intel results={url.intel} />
        </li>
      ))}
    </ol>
  )
}

// ---- Attachments

const fileFlags = (file: AttachmentFinding) =>
  [
    // These three cover the file and the names inside it, when it is a ZIP.
    file.executable && "is or holds a program or script",
    file.double_extension && "it or a file inside has an executable behind a document extension",
    file.rtlo_filename && "it or a file inside has a direction control in its name",
    file.type_mismatch && "its name and its contents disagree",
    file.macros && "has macros",
    file.yara_hits.length > 0 && `YARA: ${file.yara_hits.join(", ")}`,
    file.encrypted_archive && "encrypted archive",
    file.scan_incomplete && "scan incomplete",
  ].filter((flag): flag is string => Boolean(flag))

function attachmentsSummary(files: AttachmentFinding[]): string {
  if (files.length === 0) return "No attachments"
  const flagged = files.filter((f) => fileFlags(f).length > 0).length
  return plural(files.length, "file") + (flagged > 0 ? `, ${flagged} flagged` : ", none flagged")
}

function Attachments({ files }: { files: AttachmentFinding[] }) {
  if (files.length === 0) return <None>This email has no attachments.</None>
  return (
    <ol className="flex flex-col gap-4">
      {files.map((file, n) => (
        <li key={n} className="flex flex-col gap-1">
          <span className="font-mono break-all">{file.filename ?? "(no name)"}</span>
          <Fields>
            <Field name="Contents">{file.real_type ?? <None>Not recognised</None>}</Field>
            <Field name="Declared">{mono(file.declared_type)}</Field>
            <Field name="SHA-256">{mono(file.sha256)}</Field>
            {file.archive_entries.length > 0 && (
              <Field name="Inside">
                <ul className="flex flex-col gap-0.5 font-mono break-all">
                  {file.archive_entries.map((entry, i) => (
                    <li key={i}>{entry}</li>
                  ))}
                </ul>
              </Field>
            )}
          </Fields>
          <Flags flags={fileFlags(file)} />
          <Intel results={file.intel} />
        </li>
      ))}
    </ol>
  )
}

// ---- Authentication

const AUTH = [
  { key: "spf", name: "SPF", means: "Was the sending server allowed to send for this domain?" },
  { key: "dkim", name: "DKIM", means: "Is the message signed by its domain, and unchanged?" },
  { key: "dmarc", name: "DMARC", means: "Does the From domain's own policy pass?" },
  { key: "arc", name: "ARC", means: "Did a forwarding server vouch for the earlier results?" },
] as const

// Every check unrun for the same reason (no DNS without --live): one line, not four.
function sharedSkip(auth: Verdict["auth"]): string | null {
  const checks: AuthCheck[] = AUTH.map(({ key }) => auth[key])
  const same = checks.every((c) => c.result === "none" && c.detail === checks[0].detail)
  return same ? checks[0].detail : null
}

function authSummary(auth: Verdict["auth"]): string {
  if (sharedSkip(auth) !== null) return "Not checked"
  return AUTH.map(({ key, name }) => `${name} ${auth[key].result}`).join(" · ")
}

function Authentication({ auth }: { auth: Verdict["auth"] }) {
  const skipped = sharedSkip(auth)
  if (skipped !== null) {
    return (
      <p className="text-muted-foreground">
        SPF, DKIM, DMARC and ARC were not checked: {skipped.replace(/^not checked: /, "")}.
      </p>
    )
  }
  return (
    <Fields>
      {AUTH.map(({ key, name, means }) => (
        <Field key={key} name={name}>
          <span className="font-semibold">{auth[key].result}</span>
          <span className="text-muted-foreground"> · {auth[key].detail}</span>
          <span className="block text-xs text-muted-foreground">{means}</span>
        </Field>
      ))}
    </Fields>
  )
}

// ---- Shared pieces

function Fields({ children }: { children: ReactNode }) {
  return <dl className="flex flex-col gap-2">{children}</dl>
}

function Field({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5 sm:flex-row sm:gap-4">
      <dt className="w-28 shrink-0 text-muted-foreground">{name}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  )
}

function None({ children = "None" }: { children?: ReactNode }) {
  return <span className="text-muted-foreground">{children}</span>
}

const mono = (value: string | null) =>
  value === null ? <None /> : <span className="font-mono break-all">{value}</span>

function Flags({ flags }: { flags: string[] }) {
  if (flags.length === 0) return null
  return <p className="font-semibold">{flags.join(" · ")}</p>
}

const INTEL_NAME = { urlhaus: "URLhaus", virustotal: "VirusTotal" } as const

function Intel({ results }: { results: IntelResult[] }) {
  if (results.length === 0) return null
  return (
    <ul className="flex flex-col gap-0.5">
      {results.map((r) => (
        <li key={r.source}>
          {INTEL_NAME[r.source]}: {r.result}
          {r.detections !== null && ` (${plural(r.detections, "engine")})`}
          <span className="text-muted-foreground"> · checked {r.checked_at.slice(0, 10)}</span>
        </li>
      ))}
    </ul>
  )
}
