import { ArrowLeft } from "lucide-react"
import type { Metadata } from "next"
import Link from "next/link"

import { CONTACT, PUBLISHER, SiteFooter } from "@/components/site-footer"
import { TopBar } from "@/components/top-bar"

export const metadata: Metadata = { title: "Privacy · Litir Triage" }

const link = "rounded-sm text-primary underline underline-offset-4"

// The privacy note for the hosted demo (task 20, D-157; tasks/legal-audit.md A.1 and A.4). Every
// line must stay true of the code: no cookies, no analytics, no form, and one value in the
// browser's sessionStorage. Change this page when any of that changes.
export default function Privacy() {
  return (
    <div className="flex min-h-dvh flex-col md:h-dvh">
      <TopBar search={false} />
      <main className="relative flex-1 px-5 py-10 md:min-h-0 md:overflow-y-auto">
        <article className="mx-auto flex max-w-prose flex-col gap-4">
          <h1 className="text-3xl font-semibold tracking-tight">Privacy</h1>
          <p className="text-muted-foreground">Updated 31 December 2026</p>

          <p>
            {PUBLISHER} publishes this demo of Litir Triage, a phishing triage tool built as a portfolio
            lab for SigKollect, a fictional payments company. It is read only: it has no accounts, no forms and no uploads, and it takes nothing in.
          </p>

          <h2 className="mt-4 text-2xl font-semibold tracking-tight">What the demo keeps</h2>
          <p>
            Nothing about you. It sets no cookies and runs no analytics or tracking. The one thing it
            stores is the triage list&apos;s scroll position, in your own browser (session storage), so
            the list keeps its place when you go back to it. It is never sent anywhere, and your browser
            deletes it when you close the tab.
          </p>

          <h2 className="mt-4 text-2xl font-semibold tracking-tight">What the host keeps</h2>
          <p>
            Vercel Inc., in the United States, hosts the demo. Like any web server, it records each
            request, such as your IP address, the time, the page and your browser, to deliver the site
            and protect it from abuse. Vercel&apos;s{" "}
            <a href="https://vercel.com/legal/privacy-notice" className={link}>
              privacy notice
            </a>{" "}
            covers those records and how long they are kept.
          </p>

          <h2 className="mt-4 text-2xl font-semibold tracking-tight">The emails</h2>
          <p>
            The emails are test data, not anyone&apos;s mailbox. Six are phishing samples that Sublime
            Security published for testing under the{" "}
            <a href="/licenses/sublime-rules.txt" className={link}>
              MIT licence
            </a>
            ; two of them use the names of real Sublime staff, as Sublime published them. The rest were
            written for this lab.
          </p>

          <h2 className="mt-4 text-2xl font-semibold tracking-tight">Contact</h2>
          <p>
            For a question about this note or the demo, email{" "}
            <a href={`mailto:${CONTACT}`} className={link}>
              {CONTACT}
            </a>
            .
          </p>

          <Link href="/" className="mt-4 flex items-center gap-1.5 rounded-sm text-sm text-primary underline-offset-4 hover:underline">
            <ArrowLeft aria-hidden="true" className="size-4" />
            Reported emails
          </Link>
        </article>
      </main>
      <SiteFooter />
    </div>
  )
}
