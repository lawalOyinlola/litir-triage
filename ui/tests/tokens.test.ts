// Task 14's check: the screen is built from tokens only, and the tokens are readable.
import { readdirSync, readFileSync, statSync } from "node:fs"
import { join } from "node:path"

import { describe, expect, test } from "vitest"

const ui = join(__dirname, "..")
const css = readFileSync(join(ui, "app/globals.css"), "utf8")

// Our own screen and component files. components/ui is shadcn's code, kept close to upstream.
function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return name === "ui" ? [] : sources(path)
    return /\.(tsx?|css)$/.test(name) && name !== "globals.css" ? [path] : []
  })
}

describe("tokens only", () => {
  const files = [...sources(join(ui, "app")), ...sources(join(ui, "components"))]

  test("finds the files it checks", () => {
    expect(files.length).toBeGreaterThan(1)
  })

  test.each(files)("%s has no raw colour and no arbitrary Tailwind value", (file) => {
    const text = readFileSync(file, "utf8")
    expect(text).not.toMatch(/#[0-9a-f]{3,8}\b/i) // a hex colour
    expect(text).not.toMatch(/\b(rgba?|hsla?|oklch|oklab)\(/i) // a colour function
    expect(text).not.toMatch(/[a-z]-\[[^\]]+\]/) // an arbitrary value, such as p-[13px]
  })
})

// WCAG 2.2 contrast, computed from the token values in globals.css.
type Rgb = [number, number, number] // linear sRGB, 0 to 1

function token(name: string): Rgb {
  const m = css.match(new RegExp(`--${name}:\\s*oklch\\(([\\d.]+) ([\\d.]+) ([\\d.]+)\\)`))
  if (!m) throw new Error(`token --${name} is missing or not oklch`)
  const [l, c, h] = m.slice(1).map(Number)
  // OKLCH to OKLab to linear sRGB (Björn Ottosson's matrices, as in CSS Color 4).
  const a = c * Math.cos((h * Math.PI) / 180)
  const b = c * Math.sin((h * Math.PI) / 180)
  const l_ = (l + 0.3963377774 * a + 0.2158037573 * b) ** 3
  const m_ = (l - 0.1055613458 * a - 0.0638541728 * b) ** 3
  const s_ = (l - 0.0894841775 * a - 1.291485548 * b) ** 3
  const rgb: Rgb = [
    4.0767416621 * l_ - 3.3077115913 * m_ + 0.2309699292 * s_,
    -1.2684380046 * l_ + 2.6097574011 * m_ - 0.3413193965 * s_,
    -0.0041960863 * l_ - 0.7034186147 * m_ + 1.707614701 * s_,
  ]
  return rgb.map((v) => Math.min(1, Math.max(0, v))) as Rgb
}

const encode = (v: number) => (v <= 0.0031308 ? 12.92 * v : 1.055 * v ** (1 / 2.4) - 0.055)
const decode = (v: number) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)

// A colour at `alpha` over a background, blended as the browser does, in gamma-encoded sRGB.
function over(top: Rgb, alpha: number, under: Rgb): Rgb {
  return top.map((t, i) => decode(alpha * encode(t) + (1 - alpha) * encode(under[i]))) as Rgb
}

const luminance = ([r, g, b]: Rgb) => 0.2126 * r + 0.7152 * g + 0.0722 * b
function contrast(x: Rgb, y: Rgb): number {
  const [hi, lo] = [luminance(x), luminance(y)].sort((p, q) => q - p)
  return (hi + 0.05) / (lo + 0.05)
}

describe("contrast", () => {
  // Body text needs 4.5:1 (WCAG 1.4.3, AA).
  const pairs: [string, Rgb, Rgb][] = [
    ["foreground on background", token("foreground"), token("background")],
    ["foreground on card", token("foreground"), token("card")],
    ["muted text on background", token("muted-foreground"), token("background")],
    ["muted text on card", token("muted-foreground"), token("card")],
    ["muted text on muted", token("muted-foreground"), token("muted")],
    ["foreground on desk", token("foreground"), token("desk")],
    ["muted text on desk", token("muted-foreground"), token("desk")],
    ["primary button text", token("primary-foreground"), token("primary")],
    ["ink link on paper", token("primary"), token("background")],
    ["selected row text", token("accent-foreground"), token("accent")],
    ["selected row date", token("muted-foreground"), token("accent")],
    ["error text on paper", token("destructive"), token("background")],
  ]
  // A verdict badge: its colour as text, on 10% of itself over the card (VerdictBadge).
  for (const v of ["clean", "suspicious", "phishing"]) {
    const ink = token(`verdict-${v}`)
    pairs.push([`${v} badge on card`, ink, over(ink, 0.1, token("card"))])
    pairs.push([`${v} badge on background`, ink, over(ink, 0.1, token("background"))])
    // In the triage list (task 15): a row on the desk, and the selected row.
    pairs.push([`${v} badge on desk`, ink, over(ink, 0.1, token("desk"))])
    pairs.push([`${v} badge on a selected row`, ink, over(ink, 0.1, token("accent"))])
  }
  // The Wash Rule (DESIGN.md): a risky row on 8% of its verdict over the desk (12% on hover), and
  // a risky email's header on 8% over the paper. Ink, Soft Ink and the badge must read on each.
  for (const v of ["suspicious", "phishing"]) {
    const ink = token(`verdict-${v}`)
    const grounds: [string, Rgb][] = [
      ["row", over(ink, 0.08, token("desk"))],
      ["hovered row", over(ink, 0.12, token("desk"))],
      ["email header", over(ink, 0.08, token("background"))],
    ]
    for (const [where, ground] of grounds) {
      pairs.push([`text on a ${v} ${where}`, token("foreground"), ground])
      pairs.push([`muted text on a ${v} ${where}`, token("muted-foreground"), ground])
      // A flagged evidence cell has the email header's wash, with ATT&CK and Details links on it.
      pairs.push([`ink link on a ${v} ${where}`, token("primary"), ground])
    }
    // On a washed row the stamp sits on the plain card (VerdictBadge onWash): a second wash on top
    // of the row's left it under 4.5:1. The email header keeps the washed stamp, which passes.
    pairs.push([`${v} badge on a ${v} row (on the card)`, ink, token("card")])
    pairs.push([`${v} badge on a ${v} email header`, ink, over(ink, 0.1, grounds[2][1])])
  }

  test.each(pairs)("%s is at least 4.5:1", (_, text, ground) => {
    expect(contrast(text, ground)).toBeGreaterThanOrEqual(4.5)
  })

  // The focus ring (globals.css) needs 3:1 against every ground it is drawn on (WCAG 1.4.11).
  const ring = token("ring")
  const rings: [string, Rgb][] = [
    ["paper", token("background")],
    ["desk", token("desk")],
    ["card", token("card")],
    ["selected row", token("accent")],
  ]
  for (const v of ["suspicious", "phishing"]) {
    const ink = token(`verdict-${v}`)
    rings.push([`${v} row`, over(ink, 0.12, token("desk"))], [`${v} email header`, over(ink, 0.08, token("background"))])
  }
  // The score bar (components/reasons.tsx): each segment, in its verdict ink, on the empty track.
  const graphics: [string, Rgb, Rgb][] = ["clean", "suspicious", "phishing"].map((v) => [
    `${v} score segment on the track`,
    token(`verdict-${v}`),
    token("muted"),
  ])
  test.each(graphics)("%s is at least 3:1", (_, mark, ground) => {
    expect(contrast(mark, ground)).toBeGreaterThanOrEqual(3)
  })

  test.each(rings)("the focus ring on %s is at least 3:1", (_, ground) => {
    expect(contrast(ring, ground)).toBeGreaterThanOrEqual(3)
  })
})
