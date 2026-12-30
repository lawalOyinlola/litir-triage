import { ArrowLeft } from "lucide-react"
import type { Metadata } from "next"
import Link from "next/link"
import { notFound } from "next/navigation"
import { Suspense } from "react"

import { Checks } from "@/components/checks"
import { EmailBody } from "@/components/email-body"
import { Indicators } from "@/components/indicators"
import { ScoreBar } from "@/components/reasons"
import { VerdictBadge, type VerdictLabel } from "@/components/verdict-badge"
import { cn } from "@/lib/utils"
import { findVerdict, formatFull, isFuture, senderName, verdicts } from "@/lib/verdicts"

// One page per email, built ahead of time, so the static demo (task 18) needs no server and a
// reviewer can link to one email. Any other id is a 404.
export function generateStaticParams() {
  return verdicts.map((v) => ({ id: v.message_id }))
}

export async function generateMetadata({ params }: PageProps<"/email/[id]">): Promise<Metadata> {
  const verdict = findVerdict((await params).id)
  return { title: verdict ? `${verdict.subject ?? "(no subject)"} · Litir Triage` : "Not found" }
}

// The reading pane: the header (task 15), then the evidence (task 17: the score bar, the evidence
// grid by area and the indicators to block), then the email itself, last, as untrusted material
// (task 16).
//
// The page does not read `params` itself. With partial prefetching, Next.js prefetches one shell
// for this route and reuses it for every email; reading the id at the top would tie the shell to
// one link and make each navigation wait. So the shell (the back link and a skeleton shaped like
// the pane) paints at once, and the part that needs the id streams into the Suspense boundary.
export default function EmailPage({ params }: PageProps<"/email/[id]">) {
  return (
    <article className="mx-auto flex max-w-3xl flex-col gap-6 px-5 py-6 md:px-10 md:py-10">
      <Link
        href="/"
        scroll={false} // the list puts itself back where it was (components/triage-list.tsx)
        className="flex w-fit items-center gap-1.5 text-sm text-primary underline-offset-4 hover:underline md:hidden"
      >
        <ArrowLeft aria-hidden="true" className="size-4" />
        Reported emails
      </Link>
      <Suspense fallback={<PaneSkeleton />}>
        <Pane params={params} />
      </Suspense>
    </article>
  )
}

// A risky email's header sits on a faint wash of its verdict colour, the same as its row in the
// list, with one line on what to do. A clean header stays plain paper (DESIGN.md, "The Wash Rule").
const WASH: Record<VerdictLabel, string> = {
  phishing: "border-verdict-phishing/20 bg-verdict-phishing/8",
  suspicious: "border-verdict-suspicious/20 bg-verdict-suspicious/8",
  clean: "border-transparent",
}

const ADVICE: Record<VerdictLabel, string | null> = {
  phishing: "Treat this as phishing: do not open its links or attachments, and do not reply.",
  suspicious: "Not proven either way: check with the sender another way before you trust it.",
  clean: null,
}

async function Pane({ params }: { params: PageProps<"/email/[id]">["params"] }) {
  const verdict = findVerdict((await params).id)
  if (!verdict) notFound()
  const address = verdict.sender.from_address

  return (
    <>
      <header className={cn("-mx-4 flex flex-col gap-4 rounded-lg border p-4", WASH[verdict.label])}>
        <VerdictBadge label={verdict.label} score={verdict.score} />
        <h1
          dir="auto"
          className={
            verdict.subject
              ? "text-3xl font-semibold tracking-tight break-words"
              : "text-3xl font-semibold tracking-tight text-muted-foreground"
          }
        >
          {verdict.subject ?? "(no subject)"}
        </h1>
        {ADVICE[verdict.label] && <p className="font-medium">{ADVICE[verdict.label]}</p>}
        <dl className="flex flex-col gap-2 text-sm">
          <div className="flex flex-col gap-0.5 sm:flex-row sm:gap-6">
            <dt className="w-12 shrink-0 font-semibold text-muted-foreground">From</dt>
            <dd className="flex min-w-0 flex-col">
              <span dir="auto" className="break-words">{senderName(verdict)}</span>
              {address && address !== senderName(verdict) && (
                <span className="font-mono break-all text-muted-foreground">{address}</span>
              )}
            </dd>
          </div>
          <div className="flex flex-col gap-0.5 sm:flex-row sm:gap-6">
            <dt className="w-12 shrink-0 font-semibold text-muted-foreground">Sent</dt>
            <dd className="tabular-nums">
              {verdict.sent_at ? formatFull(verdict.sent_at) : "No date"}
              {isFuture(verdict) && (
                <span className="text-muted-foreground"> (later than the analysis: the sender set this date)</span>
              )}
            </dd>
          </div>
        </dl>
      </header>

      <ScoreBar verdict={verdict} />
      <Checks verdict={verdict} />
      <Indicators iocs={verdict.iocs} />

      {/* Keyed, so another email starts from its own loading state, never the last one's body. */}
      <EmailBody key={verdict.message_id} id={verdict.message_id} />
    </>
  )
}

// The same shapes as the pane, so nothing moves when the content arrives. No pulse: it shows for
// a moment, and motion there would only draw the eye to the wait.
function PaneSkeleton() {
  return (
    <div aria-hidden="true" className="flex flex-col gap-6">
      <div className="-mx-4 flex flex-col gap-4 border border-transparent p-4">
        <div className="h-6 w-28 rounded-sm bg-muted" />
        <div className="h-9 w-3/4 rounded-md bg-muted" />
        <div className="flex flex-col gap-2">
          <div className="h-5 w-1/2 rounded-sm bg-muted" />
          <div className="h-5 w-1/3 rounded-sm bg-muted" />
        </div>
      </div>
      <div className="flex flex-col gap-3">
        <div className="h-6 w-40 rounded-sm bg-muted" />
        <div className="h-24 rounded-md bg-muted" />
      </div>
    </div>
  )
}
