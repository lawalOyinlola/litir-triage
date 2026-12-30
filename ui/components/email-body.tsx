"use client"

import { useEffect, useState } from "react"

import { Button } from "@/components/ui/button"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { checkBody, FRAME_SANDBOX, frameDocument, type Body } from "@/lib/body"

type View = "html" | "text"
type State = { status: "loading" } | { status: "failed" } | { status: "ready"; body: Body }

// The reported email itself (task 16, PRODUCT.md principle 3: hostile content is contained, and
// visibly so). It sits on the Sheet colour inside a Hairline, apart from the tool's own interface,
// and the label row says what has been switched off.
export function EmailBody({ id }: { id: string }) {
  const [state, setState] = useState<State>({ status: "loading" })
  const [view, setView] = useState<View>("html")
  const [attempt, setAttempt] = useState(0) // a new attempt fetches again (the Try again button)

  useEffect(() => {
    let current = true
    fetch(`/bodies/${id}.json`)
      .then((response) => {
        if (!response.ok) throw new Error(String(response.status))
        return response.json()
      })
      .then((data) => current && setState({ status: "ready", body: checkBody(data) }))
      .catch(() => current && setState({ status: "failed" }))
    return () => {
      current = false
    }
  }, [id, attempt])

  function retry() {
    setState({ status: "loading" })
    setAttempt((n) => n + 1)
  }

  const body = state.status === "ready" ? state.body : null
  const both = Boolean(body?.html && body?.text)
  const shown: View | null = body ? (body.html && (view === "html" || !body.text) ? "html" : body.text ? "text" : null) : null

  return (
    <section aria-labelledby="message" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <div className="flex items-center gap-3">
          <h2 id="message" className="text-sm font-semibold text-muted-foreground">
            Reported email
          </h2>
          {both && (
            <ToggleGroup
              type="single"
              size="sm"
              spacing={1}
              value={view}
              onValueChange={(value: View | "") => value && setView(value)}
              aria-label="Show the email as"
            >
              <ToggleGroupItem
                value="html"
                className="border border-transparent text-muted-foreground transition-none aria-checked:border-border aria-checked:bg-background aria-checked:text-foreground"
              >
                HTML
              </ToggleGroupItem>
              <ToggleGroupItem
                value="text"
                className="border border-transparent text-muted-foreground transition-none aria-checked:border-border aria-checked:bg-background aria-checked:text-foreground"
              >
                Plain text
              </ToggleGroupItem>
            </ToggleGroup>
          )}
        </div>
        {body && (
          <p className="text-xs text-muted-foreground">
            Scripts, forms and links are off
            {body.remote_images > 0 &&
              ` · ${body.remote_images} remote ${body.remote_images === 1 ? "image" : "images"} blocked`}
          </p>
        )}
      </div>

      {state.status === "loading" && (
        <div role="status" className="h-160 rounded-md border bg-muted">
          <span className="sr-only">Loading the email</span>
        </div>
      )}
      {state.status === "failed" && (
        <div role="alert" className="flex flex-col items-start gap-3 rounded-md border bg-card p-4 text-sm">
          <p className="text-muted-foreground">
            The email could not be loaded. The verdict above still stands; only the copy of the message is
            missing.
          </p>
          <Button variant="outline" size="sm" onClick={retry}>
            Try again
          </Button>
        </div>
      )}
      {body && shown === null && (
        <p className="rounded-md border bg-card p-4 text-sm text-muted-foreground">
          {body.cut
            ? "The body was past the size or structure limits, so none of it is shown."
            : "This email has no text or HTML body."}
        </p>
      )}
      {body && shown === "html" && (
        <iframe
          sandbox={FRAME_SANDBOX}
          srcDoc={frameDocument(body.html!)}
          referrerPolicy="no-referrer"
          title="The reported email, with scripts, forms and links switched off"
          className="h-160 w-full rounded-md border bg-card"
        />
      )}
      {body && shown === "text" && (
        <div className="rounded-md border bg-card p-4">
          <p dir="auto" className="max-w-prose text-sm whitespace-pre-wrap break-words">
            {body.text}
          </p>
        </div>
      )}
      {body?.cut && shown !== null && (
        <p className="text-xs text-muted-foreground">
          Only part of this email is shown: it was past the size or structure limits.
        </p>
      )}
    </section>
  )
}
