import Link from "next/link"

import { SearchBox } from "@/components/search"
import { cn } from "@/lib/utils"

// The app's bar across the top of both panes: the mark, the name and the search. On a phone it
// stays at the top while the page scrolls; the search hides while an email is open there, since
// the list it filters is hidden too.
// `search` is off on pages with no list to filter, such as the 404 page.
export function TopBar({ emailOpen = false, search = true }: { emailOpen?: boolean; search?: boolean }) {
  return (
    <header className="sticky top-0 z-20 flex h-14 shrink-0 items-center gap-4 border-b bg-background px-4 md:px-5">
      <Link
        href="/"
        className="flex shrink-0 items-center gap-2.5 rounded-md"
      >
        <Mark />
        <span className="text-lg font-semibold tracking-tight">Litir Triage</span>
      </Link>
      <span className="hidden shrink-0 text-sm text-muted-foreground lg:inline">for SigKollect</span>
      {search && <SearchBox className={cn("ml-auto w-full max-w-80", emailOpen && "hidden md:flex")} />}
    </header>
  )
}

// The same letter as app/icon.svg, drawn with the tokens so it follows them.
function Mark() {
  return (
    <svg aria-hidden="true" viewBox="0 0 32 32" className="size-7">
      <rect width="32" height="32" rx="6" className="fill-primary" />
      <rect x="6" y="9" width="20" height="14" rx="1.5" className="fill-background" />
      <path d="M6.8 10 16 17l9.2-7" fill="none" strokeWidth="2" strokeLinejoin="round" className="stroke-primary" />
    </svg>
  )
}
