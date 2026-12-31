"use client"

import Link from "next/link"
import { useParams } from "next/navigation"
import { useEffect, useRef, useState, type KeyboardEvent } from "react"

import { useSearch } from "@/components/search"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { VerdictBadge, type VerdictLabel } from "@/components/verdict-badge"
import { matches } from "@/lib/search"
import type { Row } from "@/lib/verdicts"
import { cn } from "@/lib/utils"

type Filter = "all" | VerdictLabel

// On a phone the window scrolls the list, and the list is hidden while an email is open, so the
// page gets short and the browser loses the list's place. The place is kept here instead.
const LIST_SCROLL = "litir:list-scroll"

function remember() {
  try {
    sessionStorage.setItem(LIST_SCROLL, String(window.scrollY))
  } catch {} // storage can be off; then the list opens at the top
}

function restore() {
  try {
    const y = Number(sessionStorage.getItem(LIST_SCROLL))
    if (y > 0) window.scrollTo(0, y)
  } catch {}
}

const FILTERS: { value: Filter; word: string }[] = [
  { value: "all", word: "All" },
  { value: "phishing", word: "Phishing" },
  { value: "suspicious", word: "Suspicious" },
  { value: "clean", word: "Clean" },
]

// The queue of reported emails (task 15, DESIGN.md "Lists"). Each row is a link to the email's own
// page, so Tab, Enter, a middle click and the back button all work as on any page. Up and Down
// (and Home and End) move between rows as in a mail client. Nothing animates: people move through
// this list many times a day, and motion on a keyboard action only makes it feel slower.
export function TriageList({ rows }: { rows: Row[] }) {
  const { id } = useParams<{ id?: string }>()
  const [filter, setFilter] = useState<Filter>("all")
  const list = useRef<HTMLUListElement>(null)

  // Back on the list (a phone), return to its place. Opened from a link or a reload, the open
  // email's row may be far down the list: bring it into view.
  useEffect(() => {
    if (!id) return restore()
    list.current?.querySelector('[aria-current="page"]')?.scrollIntoView({ block: "nearest" })
  }, [id])

  // The search (top bar) narrows the rows first; the counts on the filters follow it.
  const { query, setQuery } = useSearch()
  const found = rows.filter((r) => matches(r, query))
  const count = (f: Filter) => (f === "all" ? found.length : found.filter((r) => r.label === f).length)
  const shown = filter === "all" ? found : found.filter((r) => r.label === filter)

  function move(event: KeyboardEvent<HTMLUListElement>) {
    const keys = ["ArrowDown", "ArrowUp", "Home", "End"]
    if (!keys.includes(event.key) || !list.current) return
    const links = [...list.current.querySelectorAll<HTMLAnchorElement>("a")]
    const at = links.indexOf(document.activeElement as HTMLAnchorElement)
    if (at === -1) return
    event.preventDefault()
    const next = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: links.length - 1 }[event.key]!
    links[Math.min(Math.max(next, 0), links.length - 1)].focus()
  }

  return (
    <section aria-labelledby="queue" className="flex min-h-0 flex-1 flex-col">
      <header className="flex flex-col gap-3 border-b px-4 pt-5 pb-3">
        <h2 id="queue" className="text-base font-semibold">
          Reported emails
        </h2>
        <ToggleGroup
          type="single"
          size="sm"
          spacing={1}
          value={filter}
          onValueChange={(value: Filter | "") => value && setFilter(value)}
          aria-label="Show"
          className="flex-wrap"
        >
          {FILTERS.map(({ value, word }) => (
            <ToggleGroupItem
              key={value}
              value={value}
              className="gap-1.5 border border-transparent text-muted-foreground transition-none aria-checked:border-border aria-checked:bg-background aria-checked:text-foreground"
            >
              {word}
              <span className="font-mono tabular-nums">{count(value)}</span>
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </header>

      <p aria-live="polite" className="sr-only">
        {query.trim() && `${shown.length} ${shown.length === 1 ? "email matches" : "emails match"}`}
      </p>
      {shown.length === 0 ? (
        <Empty filter={filter} query={query.trim()} onClear={() => setQuery("")} />
      ) : (
        <ul ref={list} onKeyDown={move} className="relative min-h-0 flex-1 divide-y overflow-y-auto">
          {shown.map((row) => (
            <li key={row.id}>
              <RowLink row={row} selected={row.id === id} />
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

// Phishing and suspicious rows sit on a faint wash of their verdict colour, so they stand out
// from the clean ones before anyone reads a stamp (DESIGN.md, "The Wash Rule"). The open email's
// row keeps the Indigo Wash instead, so it is always clear which one is open.
const WASH: Record<VerdictLabel, string> = {
  phishing: "bg-verdict-phishing/8 hover:bg-verdict-phishing/12",
  suspicious: "bg-verdict-suspicious/8 hover:bg-verdict-suspicious/12",
  clean: "hover:bg-background",
}

function RowLink({ row, selected }: { row: Row; selected: boolean }) {
  return (
    <Link
      href={`/email/${row.id}`}
      onClick={remember}
      aria-current={selected ? "page" : undefined}
      data-focus="inset" // the list clips anything outside a row, so the focus ring goes inside
      className={cn(
        "flex flex-col gap-1 px-4 py-3",
        selected ? "bg-accent text-accent-foreground" : WASH[row.label],
      )}
    >
      <span className="flex items-baseline justify-between gap-3">
        <span dir="auto" className="truncate font-semibold">
          {row.sender}
        </span>
        <span className="shrink-0 text-xs text-muted-foreground tabular-nums">
          {row.date ?? "No date"}
          {row.futureDate && " (future)"}
        </span>
      </span>
      <span className="flex items-center justify-between gap-3">
        <span dir="auto" className={cn("truncate text-sm", !row.subject && "text-muted-foreground")}>
          {row.subject ?? "(no subject)"}
        </span>
        {/* Clean is most of the list, so its stamp stays quiet; the email itself shows the full one. */}
        <VerdictBadge
          label={row.label}
          quiet={row.label === "clean"}
          onWash={row.label !== "clean" && !selected}
        />
      </span>
    </Link>
  )
}

function Empty({ filter, query, onClear }: { filter: Filter; query: string; onClear: () => void }) {
  if (query) {
    return (
      <div className="flex flex-col items-start gap-2 px-4 py-6 text-sm text-muted-foreground">
        {/* A long query is cut with an ellipsis on one line; the full text stays in the search box
            and in the title, for a pointer. */}
        <p className="flex w-full min-w-0">
          <span className="shrink-0 whitespace-pre">No {filter === "all" ? "" : `${filter} `}emails match &ldquo;</span>
          <span dir="auto" title={query} className="min-w-0 truncate font-medium text-foreground">
            {query}
          </span>
          <span className="shrink-0">&rdquo;.</span>
        </p>
        <button type="button" onClick={onClear} className="rounded-sm text-primary underline-offset-4 hover:underline">
          Clear the search
        </button>
      </div>
    )
  }
  if (filter !== "all") {
    return <p className="px-4 py-6 text-sm text-muted-foreground">No {filter} emails in this queue.</p>
  }
  return (
    <div className="flex flex-col gap-2 px-4 py-6 text-sm text-muted-foreground">
      <p>No reported emails yet.</p>
      <p>
        Analyse the committed emails with <code className="font-mono">uv run python scripts/ui_data.py</code>.
      </p>
    </div>
  )
}
