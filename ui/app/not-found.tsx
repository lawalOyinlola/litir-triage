import { ArrowLeft } from "lucide-react"
import type { Metadata } from "next"
import Link from "next/link"

import { SiteFooter } from "@/components/site-footer"
import { TopBar } from "@/components/top-bar"

export const metadata: Metadata = { title: "Page not found · Litir Triage" }

// Any address the app has no page for, a link to no email included: the static export (task 18)
// writes this page as out/404.html, the one page a static host shows for every missing address.
// The address itself is not shown: it can be anything, of any length.
export default function NotFound() {
  return (
    <div className="flex min-h-dvh flex-col md:h-dvh">
      <TopBar search={false} />
      <main className="relative flex flex-1 px-5 py-10 md:min-h-0 md:overflow-y-auto">
        <div className="m-auto flex max-w-prose flex-col items-start gap-4">
          <p className="font-mono text-sm text-muted-foreground">404</p>
          <h1 className="text-3xl font-semibold tracking-tight">There is no page at this address</h1>
          <p className="text-muted-foreground">
            The link may be mistyped or out of date. The reported emails are all in the list.
          </p>
          <Link href="/" className="flex items-center gap-1.5 rounded-sm text-sm text-primary underline-offset-4 hover:underline">
            <ArrowLeft aria-hidden="true" className="size-4" />
            Reported emails
          </Link>
        </div>
      </main>
      <SiteFooter />
    </div>
  )
}
