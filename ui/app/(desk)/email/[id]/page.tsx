import { ArrowLeft } from "lucide-react"
import type { Metadata } from "next"
import Link from "next/link"
import { notFound } from "next/navigation"

import { VerdictBadge } from "@/components/verdict-badge"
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

// The reading pane's header (task 15). The message (task 16) and the reasons and indicators
// (task 17) go under it.
export default async function EmailPage({ params }: PageProps<"/email/[id]">) {
  const verdict = findVerdict((await params).id)
  if (!verdict) notFound()
  const address = verdict.sender.from_address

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

      <header className="flex flex-col gap-4">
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
    </article>
  )
}
