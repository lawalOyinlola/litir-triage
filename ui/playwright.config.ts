import { defineConfig, devices } from "@playwright/test"

// End-to-end tests (task 16): a real browser opens the built app. Vitest (tests/*.test.ts) checks
// code on its own; Playwright (tests/e2e/*.spec.ts) checks what a browser actually does.
const PORT = 3100

export default defineConfig({
  testDir: "tests/e2e",
  // In CI a forgotten test.only fails the run instead of quietly skipping every other test.
  forbidOnly: Boolean(process.env.CI),
  // No retries: a security test that passes on its second try is a test that failed once.
  retries: 0,
  reporter: process.env.CI ? [["list"], ["github"]] : [["list"], ["html", { open: "never" }]],
  use: {
    baseURL: `http://localhost:${PORT}`,
    trace: "retain-on-failure", // a step-by-step record of a failed test, for `playwright show-trace`
  },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"] } },
    { name: "phone", use: { ...devices["Pixel 7"] } }, // Chromium at a phone's size and touch
  ],
  // Playwright starts the app itself and waits for it: the static export in out/, served the way
  // a static host serves it (scripts/serve-static.mjs, task 18). CI builds it in an earlier step;
  // locally this builds first, or reuses an app already running on the port.
  webServer: {
    command: process.env.CI ? `pnpm start ${PORT}` : `pnpm build && pnpm start ${PORT}`,
    url: `http://localhost:${PORT}`,
    reuseExistingServer: !process.env.CI,
    timeout: 180_000,
  },
})
