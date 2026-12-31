import Link from "next/link"

import { cn } from "@/lib/utils"

// Who publishes the demo, where its emails come from, and the privacy note and contact the legal
// pass asked for (task 20, D-157; tasks/legal-audit.md A.1, A.6, A.7). One quiet line under every
// page but the token sheet. The publisher is the person, as in LICENSE; tasks/legal-audit.md
// lists what changes if the company publishes it instead.
export const PUBLISHER = "Lawal Oyinlola"
// The publisher's security labs, where this lab's write-up goes.
export const PUBLISHER_URL = "https://lawaloyinlola.com/security/labs"
export const CONTACT = "oyinlolalawal1705@gmail.com"

const link = "rounded-sm underline underline-offset-4 hover:text-foreground"

export function SiteFooter({ className }: { className?: string }) {
  return (
    <footer className={cn("shrink-0 border-t bg-background px-4 py-3 text-sm text-muted-foreground md:px-5", className)}>
      <p className="flex flex-wrap gap-x-3 gap-y-1">
        <span>
          Published by{" "}
          <a href={PUBLISHER_URL} className={link}>
            {PUBLISHER}
          </a>
        </span>
        <span>
          Phishing test emails from Sublime Security (
          <a href="/licenses/sublime-rules.txt" className={link}>
            MIT licence
          </a>
          ), the rest written for this lab
        </span>
        <Link href="/privacy" className={link}>
          Privacy
        </Link>
        <a href={`mailto:${CONTACT}`} className={link}>
          Contact
        </a>
      </p>
    </footer>
  )
}
