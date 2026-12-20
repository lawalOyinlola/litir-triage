import { Desk } from "@/components/desk"
import { TriageList } from "@/components/triage-list"
import { toRow, verdicts } from "@/lib/verdicts"

// The list lives in the layout, so on a wider screen opening another email keeps it in place,
// scroll position included, and only the reading pane changes. On a phone the list is hidden
// while an email is open; it keeps its place through session storage (components/triage-list.tsx).
export default function DeskLayout({ children }: LayoutProps<"/">) {
  return <Desk list={<TriageList rows={verdicts.map(toRow)} />}>{children}</Desk>
}
