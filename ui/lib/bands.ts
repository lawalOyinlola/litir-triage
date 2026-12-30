// The score where each label starts, as the engine reads it from rules/bands.yml. Written by
// scripts/ui_data.py, so the reasons panel cannot disagree with the engine (task 17, D-154).
import data from "@/data/bands.json"

export type Bands = { clean: number; suspicious: number; phishing: number }

export function checkBands(input: unknown): Bands {
  const b = input as Bands
  const ok =
    typeof b === "object" &&
    b !== null &&
    [b.clean, b.suspicious, b.phishing].every(Number.isInteger) &&
    b.clean === 0 &&
    b.clean < b.suspicious &&
    b.suspicious < b.phishing &&
    b.phishing <= 100
  if (!ok) throw new Error("bands.json: not the bands scripts/ui_data.py writes")
  return b
}

export const bands = checkBands(data)

// How the score came from the weights: "50 + 20 = 70 of 100", or "60 + 50 = 110, capped at 100".
export function scoreSum(weights: number[], score: number): string {
  if (weights.length === 0) return `No rule fired, so the score is ${score} of 100.`
  const total = weights.reduce((a, b) => a + b, 0)
  if (weights.length === 1 && total <= 100) return `${total} of 100.` // not "40 = 40"
  const sum = `${weights.join(" + ")} = ${total}`
  return total > 100 ? `${sum}, capped at ${score}.` : `${sum} of 100.`
}
