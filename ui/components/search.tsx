"use client"

import { Search } from "lucide-react"
import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react"

import { cn } from "@/lib/utils"

// The search lives in the top bar and filters the triage list, which is elsewhere in the tree,
// so the query is shared through context. Desk holds it, so it stays while emails open and close.
type SearchState = { query: string; setQuery: (query: string) => void }

const SearchContext = createContext<SearchState>({ query: "", setQuery: () => {} })

export function SearchProvider({ children }: { children: ReactNode }) {
  const [query, setQuery] = useState("")
  return <SearchContext.Provider value={{ query, setQuery }}>{children}</SearchContext.Provider>
}

export const useSearch = () => useContext(SearchContext)

// Long enough for any sender, subject or address worth typing; a pasted page of text is cut here.
export const MAX_QUERY = 100

// "/" jumps to the search from anywhere but a field, as in most mail clients. Escape clears it.
// It filters as you type: 54 rows need no wait and no submit.
export function SearchBox({ className }: { className?: string }) {
  const { query, setQuery } = useSearch()
  const input = useRef<HTMLInputElement>(null)

  useEffect(() => {
    function slash(event: KeyboardEvent) {
      if (event.key !== "/" || event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement
      if (target.closest("input, textarea, select, [contenteditable='true']")) return
      event.preventDefault()
      input.current?.focus()
    }
    window.addEventListener("keydown", slash)
    return () => window.removeEventListener("keydown", slash)
  }, [])

  return (
    <form role="search" onSubmit={(event) => event.preventDefault()} className={cn("relative flex", className)}>
      <label htmlFor="search" className="sr-only">
        Search reported emails
      </label>
      <Search
        aria-hidden="true"
        className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
      />
      <input
        ref={input}
        id="search"
        type="search"
        autoComplete="off"
        spellCheck={false}
        maxLength={MAX_QUERY}
        value={query}
        onChange={(event) => setQuery(event.target.value)}
        onKeyDown={(event) => {
          if (event.key !== "Escape") return
          setQuery("")
          event.currentTarget.blur()
        }}
        placeholder="Search emails"
        className="h-9 w-full min-w-0 rounded-md border border-input bg-card pr-8 pl-8 text-sm placeholder:text-muted-foreground"
      />
      <kbd
        aria-hidden="true"
        className={cn(
          "pointer-events-none absolute top-1/2 right-2 hidden -translate-y-1/2 rounded-sm border px-1.5 font-mono text-xs text-muted-foreground md:block",
          query && "md:hidden",
        )}
      >
        /
      </kbd>
    </form>
  )
}
