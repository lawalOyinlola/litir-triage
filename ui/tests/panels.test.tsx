// Task 17's check: for every committed email, the panels show exactly what its verdict holds.
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, test } from "vitest"

import data from "@/data/verdicts.json"
import { Checks } from "@/components/checks"
import { copyAllText, foundIn, Indicators } from "@/components/indicators"
import { ScoreBar } from "@/components/reasons"
import { TECHNIQUES } from "@/lib/attack"
import { bands, scoreSum } from "@/lib/bands"
import { checkVerdicts } from "@/lib/verdicts"

const verdicts = checkVerdicts(structuredClone(data))
const text = (html: string) => html.replace(/<[^>]+>/g, "").replaceAll("&amp;", "&").replaceAll("&#x27;", "'")

describe("score bar", () => {
  test.each(verdicts.map((v) => [v.message_id.slice(0, 12), v] as const))("%s: one segment per rule, and the sum", (_, v) => {
    const html = renderToStaticMarkup(<ScoreBar verdict={v} />)
    const sum = scoreSum(v.rules_fired.map((h) => h.weight), v.score)
    expect(text(html)).toContain(sum)
    expect(html).toContain(`aria-label="${sum} Suspicious from ${bands.suspicious}, phishing from ${bands.phishing}."`)
    const widths = [...html.matchAll(/style="width:([\d.]+)%"/g)].map((m) => Number(m[1]))
    expect(widths).toHaveLength(v.rules_fired.length)
    // The segments fill the bar up to the score: the weights, scaled down when they pass 100.
    expect(widths.reduce((a, b) => a + b, 0)).toBeCloseTo(v.score, 5)
    // The engine's score is the sum of the weights, capped at 100; the label follows the bands.
    const total = Math.min(100, v.rules_fired.reduce((a, h) => a + h.weight, 0))
    expect(v.score).toBe(total)
    const label = v.score >= bands.phishing ? "phishing" : v.score >= bands.suspicious ? "suspicious" : "clean"
    expect(v.label).toBe(label)
  })

  test("the sum reads plainly, capped or not", () => {
    expect(scoreSum([], 0)).toBe("No rule fired, so the score is 0 of 100.")
    expect(scoreSum([40], 40)).toBe("40 of 100.")
    expect(scoreSum([50, 20], 70)).toBe("50 + 20 = 70 of 100.")
    expect(scoreSum([60, 50], 100)).toBe("60 + 50 = 110, capped at 100.")
  })
})

describe("indicators", () => {
  test.each(verdicts.map((v) => [v.message_id.slice(0, 12), v] as const))("%s: every indicator once, defanged", (_, v) => {
    const html = renderToStaticMarkup(<Indicators iocs={v.iocs} />)
    for (const ioc of v.iocs) expect(text(html)).toContain(ioc.value)
    expect(html.match(/aria-label="Copy: /g) ?? []).toHaveLength(v.iocs.length)
    expect(text(html)).not.toMatch(/https?:\/\//) // nothing live, even before a copy
  })

  test("Copy all gives one line per indicator: kind, a tab, the defanged value", () => {
    expect(
      copyAllText([
        { kind: "url", value: "hxxps[://]bit[.]ly/33p6BKD", source_field: "urls[0]" },
        { kind: "domain", value: "bit[.]ly", source_field: "urls[0]" },
      ]),
    ).toBe("url\thxxps[://]bit[.]ly/33p6BKD\ndomain\tbit[.]ly")
  })

  test("where each was found, in plain words", () => {
    expect(foundIn("urls[0]")).toBe("link 1")
    expect(foundIn("attachments[2]")).toBe("attachment 3")
    expect(foundIn("sender.from_address")).toBe("sender From")
    expect(foundIn("sender.reply_to")).toBe("Reply-To")
    expect(foundIn("something.new")).toBe("something.new")
  })
})

describe("evidence grid", () => {
  test.each(verdicts.map((v) => [v.message_id.slice(0, 12), v] as const))("%s: each rule once, in its area, and every target", (_, v) => {
    const html = renderToStaticMarkup(<Checks verdict={v} />)
    const shown = text(html)
    for (const hit of v.rules_fired) {
      expect(shown.split(hit.reason)).toHaveLength(2) // shown exactly once
      expect(shown).toContain(hit.name)
      expect(shown).toContain(`+${hit.weight}`)
      expect(shown).toContain(`${hit.attack_technique} ${TECHNIQUES[hit.attack_technique].name}`)
    }
    expect(html.match(/<details/g)).toHaveLength(4) // a Details per area, all closed
    expect(html).not.toContain("<details open")
    for (const url of v.urls) expect(shown).toContain(url.defanged_url)
    for (const file of v.attachments) expect(shown).toContain(file.sha256)
  })

  // Each cell's markup, by area id: from its section to the next one.
  const cells = (html: string) => {
    const starts = [...html.matchAll(/aria-labelledby="area-([\w-]+)"/g)]
    return new Map(starts.map((m, i) => [m[1], html.slice(m.index, starts[i + 1]?.index ?? html.length)]))
  }
  const escape = (s: string) =>
    s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#x27;")
  const AREA_OF = [["sender-", "sender"], ["url-", "links"], ["attachment-", "attachments"], ["auth-", "auth"]] as const

  test.each(verdicts.map((v) => [v.message_id.slice(0, 12), v] as const))("%s: each rule sits in the area its id names", (_, v) => {
    const byArea = cells(renderToStaticMarkup(<Checks verdict={v} />))
    for (const hit of v.rules_fired) {
      const area = AREA_OF.find(([prefix]) => hit.rule_id.startsWith(prefix))?.[1] ?? "message-rules"
      for (const [id, cell] of byArea) expect(cell.includes(escape(hit.reason))).toBe(id === area)
    }
  })

  test("past a parse limit, links and attachments say not checked, not none", () => {
    const limited = verdicts.find((v) => v.parse_limit !== null)!
    const byArea = cells(renderToStaticMarkup(<Checks verdict={limited} />))
    for (const id of ["links", "attachments"]) {
      const cell = text(byArea.get(id)!)
      expect(cell).toContain("Not checked")
      expect(cell).toContain("the email has more than 200 MIME parts, so the parser stopped before its")
      expect(cell).not.toMatch(/No links|No attachments|has no/)
    }
    const read = verdicts.find((v) => v.parse_limit === null && v.urls.length === 0 && v.attachments.length === 0)!
    const shown = text(renderToStaticMarkup(<Checks verdict={read} />))
    expect(shown).toContain("No links")
    expect(shown).toContain("No attachments")
    expect(shown).not.toContain("Not checked:")
  })

  test.each(verdicts.map((v) => [v.message_id.slice(0, 12), v] as const))(
    "%s: a file an attachment rule fired on is never 'none flagged'",
    (_, v) => {
      const fired = v.rules_fired.some((hit) => hit.rule_id.startsWith("attachment-"))
      const cell = text(cells(renderToStaticMarkup(<Checks verdict={v} />)).get("attachments")!)
      if (fired) expect(cell).not.toContain("none flagged")
    },
  )

  test("executable, double-extension and direction-control names are flagged on their file", () => {
    for (const [rule, flag] of [
      ["attachment-executable", "is or holds a program or script"],
      ["attachment-double-extension", "it or a file inside has an executable behind a document extension"],
      ["attachment-rtlo-filename", "it or a file inside has a direction control in its name"],
    ]) {
      const v = verdicts.find((x) => x.rules_fired.some((h) => h.rule_id === rule))!
      expect(text(cells(renderToStaticMarkup(<Checks verdict={v} />)).get("attachments")!)).toContain(flag)
    }
  })

  test("ATT&CK links open MITRE's page in a new tab, with no referrer", () => {
    const v = verdicts.find((x) => x.rules_fired.length > 0)!
    const html = renderToStaticMarkup(<Checks verdict={v} />)
    expect(html).toContain(`href="${TECHNIQUES[v.rules_fired[0].attack_technique].url}"`)
    expect(html).toContain('rel="noopener noreferrer"')
  })

  test("four unrun checks for one reason are one line", () => {
    expect(text(renderToStaticMarkup(<Checks verdict={verdicts[0]} />))).toContain(
      "SPF, DKIM, DMARC and ARC were not checked: no DNS lookups without --live.",
    )
  })
})
