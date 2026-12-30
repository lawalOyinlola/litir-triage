"use client"

import { Check, Copy } from "lucide-react"
import { useEffect, useRef, useState } from "react"

import { Button } from "@/components/ui/button"
import type { Ioc, IocKind } from "@/lib/verdicts"

// The indicators to block (task 17), as one table sorted by kind. Every value is already defanged by the
// engine, and that is what Copy gives: pasted into a chat or a ticket, none of them turns back
// into a link. Copy all gives one line per indicator, kind then a tab then the value.
const KINDS: { kind: IocKind; word: string }[] = [
  { kind: "url", word: "Link" },
  { kind: "domain", word: "Domain" },
  { kind: "ip", word: "IP" },
  { kind: "email", word: "Email" },
  { kind: "sha256", word: "SHA-256" },
]

// Where the engine found each one, in plain words ("urls[0]" is the first link).
export function foundIn(field: string): string {
  const item = field.match(/^(urls|attachments)\[(\d+)\]$/)
  if (item) return `${item[1] === "urls" ? "link" : "attachment"} ${Number(item[2]) + 1}`
  const named: Record<string, string> = {
    "sender.from_address": "sender From",
    "sender.reply_to": "Reply-To",
    "sender.return_path": "Return-Path",
  }
  return named[field] ?? field
}

export const copyAllText = (iocs: Ioc[]) => iocs.map((ioc) => `${ioc.kind}\t${ioc.value}`).join("\n")

type Copied = { key: string; ok: boolean } | null

export function Indicators({ iocs }: { iocs: Ioc[] }) {
  const [copied, setCopied] = useState<Copied>(null)
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])

  async function copy(key: string, text: string) {
    let ok = true
    try {
      await navigator.clipboard.writeText(text)
    } catch {
      ok = false // no permission, or not a secure page: the values stay selectable as text
    }
    setCopied({ key, ok })
    clearTimeout(timer.current)
    timer.current = setTimeout(() => setCopied(null), 2000)
  }

  const word = (key: string) => (copied?.key === key ? (copied.ok ? "Copied" : "Could not copy") : "Copy")

  return (
    <section aria-labelledby="indicators" className="flex flex-col gap-3">
      <div className="flex items-center justify-between gap-4">
        <h2 id="indicators" className="text-base font-semibold">
          Indicators to block
        </h2>
        {iocs.length > 1 && (
          <Button variant="outline" size="sm" onClick={() => copy("all", copyAllText(iocs))}>
            <CopyIcon done={copied?.key === "all" && copied.ok} />
            {copied?.key === "all" ? word("all") : "Copy all"}
          </Button>
        )}
      </div>
      <p aria-live="polite" className="sr-only">
        {copied && (copied.ok ? "Copied, defanged" : "Could not copy. Select the text instead.")}
      </p>
      {iocs.length === 0 ? (
        <p className="text-sm text-muted-foreground">The engine found no indicators in this email.</p>
      ) : (
        <table className="w-full table-fixed border-y text-sm">
          <thead className="sr-only sm:not-sr-only">
            <tr className="border-b text-left text-xs text-muted-foreground">
              <th scope="col" className="w-20 py-2 font-medium">
                Kind
              </th>
              <th scope="col" className="py-2 font-medium">
                Value
              </th>
              <th scope="col" className="hidden w-28 py-2 font-medium sm:table-cell">
                Found in
              </th>
              <th scope="col" className="w-24 py-2">
                <span className="sr-only">Copy</span>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y">
            {KINDS.flatMap(({ kind, word: kindWord }) =>
              iocs
                .map((ioc, n) => ({ ioc, key: String(n) }))
                .filter(({ ioc }) => ioc.kind === kind)
                .map(({ ioc, key }) => (
                  <tr key={key} className="align-top">
                    <td className="py-2.5 pr-3 font-mono text-xs text-muted-foreground">{kindWord}</td>
                    <td className="py-2 pr-3">
                      <span className="font-mono break-all">{ioc.value}</span>
                      <span className="block text-xs text-muted-foreground sm:hidden">{foundIn(ioc.source_field)}</span>
                    </td>
                    <td className="hidden py-2.5 pr-3 text-xs text-muted-foreground sm:table-cell">
                      {foundIn(ioc.source_field)}
                    </td>
                    <td className="py-1.5 text-right">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => copy(key, ioc.value)}
                        aria-label={`${word(key)}: ${ioc.value}`}
                      >
                        <CopyIcon done={copied?.key === key && copied.ok} />
                        {word(key)}
                      </Button>
                    </td>
                  </tr>
                )),
            )}
          </tbody>
        </table>
      )}
    </section>
  )
}

function CopyIcon({ done }: { done: boolean }) {
  return done ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />
}
