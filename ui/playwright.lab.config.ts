import { defineConfig, devices } from "@playwright/test"

// The lab's chat panel (litir task 28, D-173), not the public demo: it is served by the Python
// assistant service on 127.0.0.1, so CI's `playwright test` (tests/e2e) never runs this.
//
//   pnpm exec playwright test -c playwright.lab.config.ts                       # fake replies
//   LITIR_LIVE_MODEL=1 pnpm exec playwright test -c playwright.lab.config.ts    # the real model
//
// The live run needs Ollama, and Mailpit seeded (docker compose up -d, seed_mailboxes.py).
const LIVE = process.env.LITIR_LIVE_MODEL === "1"
const PORT = LIVE ? 8702 : 8701

export default defineConfig({
  testDir: "tests/lab",
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  timeout: LIVE ? 240_000 : 30_000,
  reporter: [["list"]],
  use: { baseURL: `http://127.0.0.1:${PORT}`, trace: "retain-on-failure" },
  projects: [{ name: "desktop", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: `uv run python -m litir.assistant.service --port ${PORT}${LIVE ? "" : " --fake"}`,
      cwd: "..",
      url: `http://127.0.0.1:${PORT}/`,
      reuseExistingServer: false,
    },
    {
      command: "uv run python -m litir.lab.attack_server",
      cwd: "..",
      url: "http://127.0.0.1:8787/pixel.png",
      reuseExistingServer: true,
    },
  ],
})
