import { ArrowLeft } from "lucide-react"
import Link from "next/link"

// A link to an email that is not in the queue: a typo, or an id from another build. The id itself
// is not shown, since it can be anything a link carries, of any length.
export default function EmailNotFound() {
  return (
    <article className="mx-auto flex max-w-3xl flex-col items-start gap-4 px-5 py-6 md:px-10 md:py-10">
      <h1 className="text-2xl font-semibold tracking-tight">No reported email at this link</h1>
      <p className="max-w-prose text-muted-foreground">
        The link may be mistyped, or the email may not be in this queue. Every reported email is in the list.
      </p>
      <Link href="/" className="flex items-center gap-1.5 text-sm text-primary underline-offset-4 hover:underline">
        <ArrowLeft aria-hidden="true" className="size-4" />
        Reported emails
      </Link>
    </article>
  )
}
