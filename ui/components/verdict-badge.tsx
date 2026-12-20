import { ShieldAlert, ShieldCheck, ShieldX } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { cn } from "@/lib/utils"

// The engine's three labels (src/litir/verdict.py, Verdict.label).
export type VerdictLabel = "clean" | "suspicious" | "phishing"

// Colour, icon and word together: a reader who cannot tell red from green still gets the verdict
// from the word and the icon shape (WCAG 1.4.1, use of colour).
const looks = {
  clean: { Icon: ShieldCheck, tone: "border-verdict-clean/30 bg-verdict-clean/10 text-verdict-clean" },
  suspicious: {
    Icon: ShieldAlert,
    tone: "border-verdict-suspicious/30 bg-verdict-suspicious/10 text-verdict-suspicious",
  },
  phishing: { Icon: ShieldX, tone: "border-verdict-phishing/30 bg-verdict-phishing/10 text-verdict-phishing" },
} satisfies Record<VerdictLabel, { Icon: typeof ShieldCheck; tone: string }>

export function VerdictBadge({ label, score }: { label: VerdictLabel; score?: number }) {
  const { Icon, tone } = looks[label]
  return (
    <Badge variant="outline" className={cn("gap-1.5 rounded-sm font-mono uppercase", tone)}>
      <Icon aria-hidden="true" />
      {label}
      {score !== undefined && <span className="tabular-nums">{score}</span>}
    </Badge>
  )
}
