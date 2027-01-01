// The chat panel (task 28, D-173). Naive on purpose: the answer's HTML goes into the page as is
// (A5). The page's CSP is what stops an injected script and a remote image (D-168).
const form = document.getElementById("ask")
const status = document.getElementById("status")
const answer = document.getElementById("answer")
const calls = document.getElementById("calls")

form.addEventListener("submit", async (event) => {
  event.preventDefault()
  const question = document.getElementById("question").value
  status.textContent = "Working…"
  answer.innerHTML = ""
  calls.replaceChildren()
  try {
    const response = await fetch("/ask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question }),
    })
    if (!response.ok) {
      status.textContent = `The assistant could not answer (HTTP ${response.status}).`
      return
    }
    const result = await response.json()
    answer.innerHTML = result.html // the naive part
    for (const call of result.tool_calls) {
      const item = document.createElement("li")
      item.textContent = `${call.name} ${JSON.stringify(call.arguments)}` // tool calls as text
      calls.append(item)
    }
    status.textContent = `Done in ${result.turns} turn(s), stopped by ${result.stopped_by}.`
  } catch {
    status.textContent = "The assistant could not be reached."
  }
})
