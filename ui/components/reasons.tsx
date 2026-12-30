import { bands, scoreSum } from "@/lib/bands"
import type { RuleHit, Verdict } from "@/lib/verdicts"
import type { VerdictLabel } from "@/components/verdict-badge"
import { TECHNIQUES } from "@/lib/attack"
import { cn } from "@/lib/utils"

// How the score was reached, at a glance (task 17, D-154): a bar from 0 to 100 filled by one
// segment per fired rule, sized by its weight, with the two bands marked under it. When the
// weights add up past 100 the segments share the full bar, as the score is capped. The rules
// themselves are listed in their area of the evidence grid (components/checks.tsx).
const INK: Record<VerdictLabel, string> = {
  phishing: "bg-verdict-phishing",
  suspicious: "bg-verdict-suspicious",
  clean: "bg-verdict-clean",
}

export function ScoreBar({ verdict }: { verdict: Verdict }) {
  const hits = verdict.rules_fired
  const total = hits.reduce((sum, hit) => sum + hit.weight, 0)
  const scale = total > 100 ? 100 / total : 1 // each weight's share of the bar, in percent
  const sum = scoreSum(hits.map((h) => h.weight), verdict.score)
  const marks = [
    { at: bands.suspicious, word: "suspicious" },
    { at: bands.phishing, word: "phishing" },
  ]

  return (
    <section aria-labelledby="score" className="flex flex-col gap-3">
      <h2 id="score" className="text-base font-semibold">
        Why it scored {verdict.score}
      </h2>
      <div
        role="img"
        aria-label={`${sum} Suspicious from ${bands.suspicious}, phishing from ${bands.phishing}.`}
        className="flex flex-col gap-1"
      >
        <div className="flex h-3 overflow-hidden rounded-full bg-muted">
          {hits.map((hit) => (
            <div
              key={hit.rule_id}
              title={`${hit.name}: +${hit.weight}`}
              style={{ width: `${hit.weight * scale}%` }}
              className={cn("h-full border-r-2 border-background last:border-r-0", INK[verdict.label])}
            />
          ))}
        </div>
        <div aria-hidden="true" className="relative h-5 text-xs text-muted-foreground">
          <span className="absolute left-0">0</span>
          {marks.map(({ at, word }) => (
            <span
              key={word}
              style={{ left: `${at}%` }}
              className="absolute top-0 -translate-x-px border-l border-muted-foreground pl-1 tabular-nums"
            >
              {at}
              <span className="hidden sm:inline"> {word}</span>
            </span>
          ))}
          <span className="absolute right-0">100</span>
        </div>
      </div>
      <p aria-hidden="true" className="text-sm font-semibold tabular-nums">
        {sum}
      </p>
    </section>
  )
}

// One fired rule, in its area's cell: name and weight, the sentence that names its evidence, and
// its MITRE ATT&CK technique.
export function Reason({ hit }: { hit: RuleHit }) {
  const technique = TECHNIQUES[hit.attack_technique]
  return (
    <li className="flex flex-col gap-0.5">
      <p className="flex items-baseline justify-between gap-3">
        <span className="font-medium">{hit.name}</span>
        <span className="shrink-0 font-mono text-sm tabular-nums" aria-label={`weight ${hit.weight}`}>
          +{hit.weight}
        </span>
      </p>
      <p className="text-sm break-words text-muted-foreground">{hit.reason}</p>
      <a
        href={technique.url}
        target="_blank"
        rel="noopener noreferrer"
        className="w-fit rounded-sm text-xs text-primary underline-offset-4 hover:underline"
      >
        <span className="font-mono">{hit.attack_technique}</span> {technique.name}
        <span className="sr-only"> (MITRE ATT&amp;CK, opens in a new tab)</span>
      </a>
    </li>
  )
}
