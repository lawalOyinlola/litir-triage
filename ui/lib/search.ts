import type { Row } from "@/lib/verdicts"

// Addresses in the list are defanged ("billing[@]example[.]com"), but a person types
// "example.com". Both sides drop the brackets before they are compared, and case is ignored.
const plain = (text: string) => text.toLowerCase().replace(/[[\]]/g, "")

// A row matches when every word of the query is somewhere in its sender, subject or address.
export function matches(row: Row, query: string): boolean {
  const words = plain(query).split(/\s+/).filter(Boolean)
  if (words.length === 0) return true
  const text = plain([row.sender, row.subject ?? "", row.address ?? ""].join(" "))
  return words.every((word) => text.includes(word))
}
