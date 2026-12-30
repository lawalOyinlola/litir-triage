"use client"

import { ArrowLeft } from "lucide-react"
import Link from "next/link"

import { Button } from "@/components/ui/button"

// Anything that fails while the reading pane renders lands here; the list beside it stays. The
// error's own message is not shown: from the server it is a generic text with an id, and from the
// browser it can be anything, of any length.
export default function DeskError({ retry }: { error: unknown; retry: () => void }) {
  return (
    <article role="alert" className="mx-auto flex max-w-3xl flex-col items-start gap-4 px-5 py-6 md:px-10 md:py-10">
      <h1 className="text-2xl font-semibold tracking-tight">This email could not be shown</h1>
      <p className="max-w-prose text-muted-foreground">
        Something failed while the page was drawn. Try again, or open another email from the list.
      </p>
      <div className="flex flex-wrap items-center gap-4">
        <Button variant="outline" size="sm" onClick={() => retry()}>
          Try again
        </Button>
        <Link href="/" className="flex items-center gap-1.5 text-sm text-primary underline-offset-4 hover:underline">
          <ArrowLeft aria-hidden="true" className="size-4" />
          Reported emails
        </Link>
      </div>
    </article>
  )
}
