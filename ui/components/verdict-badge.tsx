import { ShieldAlert, ShieldCheck, ShieldX } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { cn } from "@/lib/utils"

// The engine's three labels (src/litir/verdict.py, Verdict.label).
export type VerdictLabel = "clean" | "suspicious" | "phishing"

// Colour, icon and word together: a reader who cannot tell red from green still gets the verdict
// from the word and the icon shape (WCAG 1.4.1, use of colour).
const looks = {
  clean: { Icon: ShieldCheck, tone: "border-verdict-clean/30 text-verdict-clean", wash: "bg-verdict-clean/10" },
  suspicious: {
    Icon: ShieldAlert,
    tone: "border-verdict-suspicious/30 text-verdict-suspicious",
    wash: "bg-verdict-suspicious/10",
  },
  phishing: { Icon: ShieldX, tone: "border-verdict-phishing/30 text-verdict-phishing", wash: "bg-verdict-phishing/10" },
} satisfies Record<VerdictLabel, { Icon: typeof ShieldCheck; tone: string; wash: string }>

// `quiet` drops the wash and border and writes the word in Soft Ink, for a list where most rows
// are clean: the stamps that need a second look stand out, and the word and icon still say it.
// `onWash` is for a stamp on a row that already has its verdict's wash: the stamp gets a plain
// sheet under it instead of a second wash, which would leave its word under 4.5:1.
export function VerdictBadge({
  label,
  score,
  quiet = false,
  onWash = false,
}: {
  label: VerdictLabel
  score?: number
  quiet?: boolean
  onWash?: boolean
}) {
  const { Icon, tone, wash } = looks[label]
  return (
    <Badge
      variant="outline"
      className={cn(
        "gap-1.5 rounded-sm font-mono uppercase",
        quiet ? "border-transparent bg-transparent text-muted-foreground" : [tone, onWash ? "bg-card" : wash],
      )}
    >
      <Icon aria-hidden="true" />
      {label}
      {score !== undefined && <span className="tabular-nums">{score}</span>}
    </Badge>
  )
}
