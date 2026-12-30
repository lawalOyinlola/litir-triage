// The MITRE ATT&CK techniques the rules map to (rules/*.yml, `attack_technique`). Names as MITRE
// writes them; each links to its own page on attack.mitre.org.
export type Technique = "T1566" | "T1566.001" | "T1566.002"

export const TECHNIQUES: Record<Technique, { name: string; url: string }> = {
  T1566: { name: "Phishing", url: "https://attack.mitre.org/techniques/T1566/" },
  "T1566.001": { name: "Spearphishing Attachment", url: "https://attack.mitre.org/techniques/T1566/001/" },
  "T1566.002": { name: "Spearphishing Link", url: "https://attack.mitre.org/techniques/T1566/002/" },
}

export const isTechnique = (value: unknown): value is Technique =>
  typeof value === "string" && Object.hasOwn(TECHNIQUES, value)
