import type { Metadata } from "next"
import { Copy } from "lucide-react"

import { VerdictBadge } from "@/components/verdict-badge"
import { Button } from "@/components/ui/button"
import { Separator } from "@/components/ui/separator"

// Task 14's check: one screen built from the tokens and primitives only. A specimen sheet, not
// the product, at /tokens; the triage list is the home page (task 15). Sample values use reserved
// names (D-135) and are defanged.
const inks = [
  ["Paper", "bg-background"],
  ["Desk", "bg-desk"],
  ["Ink", "bg-foreground"],
  ["Ink indigo", "bg-primary"],
  ["Selected", "bg-accent"],
  ["Hairline", "bg-border"],
] as const

export const metadata: Metadata = { title: "Design tokens · Litir Triage" }

export default function Tokens() {
  return (
    <main className="mx-auto flex max-w-3xl flex-col gap-10 px-6 py-12">
      <header className="flex flex-col gap-1">
        <p className="font-mono text-xs text-muted-foreground">Litir Triage · design tokens</p>
        <h1 className="text-3xl font-semibold tracking-tight">The Sorting Desk</h1>
        <p className="max-w-prose text-muted-foreground">
          Each reported email is laid out, examined and stamped once. Ink on paper; colour only
          for a verdict or the one thing in focus.
        </p>
      </header>

      <section aria-labelledby="type" className="flex flex-col gap-3">
        <h2 id="type" className="text-sm font-semibold text-muted-foreground">Type</h2>
        <p className="text-2xl font-semibold">Your mailbox is almost full</p>
        <p className="text-base">
          The link says one site and goes to another, and the sender&apos;s domain is four days old.
        </p>
        <p className="font-mono text-sm">it-support[@]mail[.]sigkollect-helpdesk[.]test</p>
        <p className="font-mono text-sm text-muted-foreground">paypa1[.]example · rnicrosoft[.]example · O0 Il1</p>
      </section>

      <Separator />

      <section aria-labelledby="inks" className="flex flex-col gap-3">
        <h2 id="inks" className="text-sm font-semibold text-muted-foreground">Paper and ink</h2>
        <ul className="grid grid-cols-3 gap-3 sm:grid-cols-6">
          {inks.map(([name, swatch]) => (
            <li key={name} className="flex flex-col gap-1.5">
              <span className={`h-10 rounded-md border ${swatch}`} />
              <span className="text-xs text-muted-foreground">{name}</span>
            </li>
          ))}
        </ul>
      </section>

      <Separator />

      <section aria-labelledby="verdicts" className="flex flex-col gap-3">
        <h2 id="verdicts" className="text-sm font-semibold text-muted-foreground">Verdict stamps</h2>
        <div className="flex flex-wrap gap-2">
          <VerdictBadge label="clean" score={0} />
          <VerdictBadge label="suspicious" score={40} />
          <VerdictBadge label="phishing" score={85} />
          <VerdictBadge label="clean" quiet />
        </div>
      </section>

      <Separator />

      <section aria-labelledby="actions" className="flex flex-col gap-3">
        <h2 id="actions" className="text-sm font-semibold text-muted-foreground">Actions</h2>
        <div className="flex flex-wrap items-center gap-2">
          <Button>Block sender</Button>
          <Button variant="outline">
            <Copy aria-hidden="true" />
            Copy defanged
          </Button>
          <Button variant="ghost">Mark as reviewed</Button>
          <Button disabled>Disabled</Button>
        </div>
        <code className="w-fit rounded-md bg-muted px-2 py-1 font-mono text-sm break-all">
          hxxps://login[.]sigkollect-helpdesk[.]test/reset
        </code>
      </section>
    </main>
  )
}
