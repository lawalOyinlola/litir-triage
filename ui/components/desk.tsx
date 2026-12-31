"use client"

import { useParams } from "next/navigation"
import type { ReactNode } from "react"

import { SearchProvider } from "@/components/search"
import { SiteFooter } from "@/components/site-footer"
import { TopBar } from "@/components/top-bar"
import { cn } from "@/lib/utils"

// The frame (task 15): the top bar, then the triage list on the Desk layer and the reading pane on
// Paper, and the footer (task 20) under both. On a phone only one pane shows at a time, as in a mail app: the list at "/", the email
// at "/email/<id>". From md up the frame is the height of the window and only the panes scroll, so
// the footer stays in view; each pane is `relative`, so an absolute element in it (an sr-only
// label) scrolls with the pane and does not make the page taller.
export function Desk({ list, children }: { list: ReactNode; children: ReactNode }) {
  const { id } = useParams<{ id?: string }>()
  return (
    <SearchProvider>
      <div className="flex min-h-dvh flex-col md:h-dvh">
        <TopBar emailOpen={Boolean(id)} />
        <div className="flex flex-1 md:min-h-0">
          <aside
            className={cn(
              "w-full flex-col bg-desk md:flex md:min-h-0 md:w-96 md:shrink-0 md:border-r",
              id ? "hidden" : "flex",
            )}
          >
            {list}
          </aside>
          <main className={cn("relative min-w-0 flex-1 md:block md:overflow-y-auto", id ? "block" : "hidden")}>
            {children}
          </main>
        </div>
        <SiteFooter />
      </div>
    </SearchProvider>
  )
}
