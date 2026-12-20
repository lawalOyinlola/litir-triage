"use client"

import { useParams } from "next/navigation"
import type { ReactNode } from "react"

import { cn } from "@/lib/utils"

// The two-pane frame (task 15): the triage list on the Desk layer, the reading pane on Paper. On a
// phone only one shows at a time, as in a mail app: the list at "/", the email at "/email/<id>".
export function Desk({ list, children }: { list: ReactNode; children: ReactNode }) {
  const { id } = useParams<{ id?: string }>()
  return (
    <div className="flex min-h-dvh md:h-dvh">
      <aside
        className={cn(
          "w-full flex-col bg-desk md:flex md:w-96 md:shrink-0 md:border-r",
          id ? "hidden" : "flex",
        )}
      >
        {list}
      </aside>
      <main className={cn("min-w-0 flex-1 md:block md:overflow-y-auto", id ? "block" : "hidden")}>
        {children}
      </main>
    </div>
  )
}
