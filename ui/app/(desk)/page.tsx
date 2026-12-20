import { verdicts } from "@/lib/verdicts"

// "/": on a phone only the list shows (components/desk.tsx); on a wider screen the pane waits for
// a choice.
export default function Home() {
  return (
    <div className="flex h-full min-h-dvh items-center justify-center px-8 md:min-h-0">
      <h1 className="sr-only">Litir Triage: reported emails</h1>
      <p className="max-w-prose text-center text-muted-foreground">
        {verdicts.length} reported emails. Select one to see its verdict.
      </p>
    </div>
  )
}
