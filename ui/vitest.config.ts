import { fileURLToPath } from "node:url"

import { defineConfig } from "vitest/config"

// The same "@/..." imports as tsconfig.json, so tests load the app's own modules.
export default defineConfig({
  resolve: { alias: { "@": fileURLToPath(new URL(".", import.meta.url)) } },
})
