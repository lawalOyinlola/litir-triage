import type { NextConfig } from "next";

// The read-only demo (task 18, D-155) is a static export: every page is HTML written by
// `next build` into out/, so the demo runs no server at all. Cache Components and partial
// prefetching do not work with an export (Next.js 16 docs, guides/static-exports.md), and
// without them `dynamicParams = false` makes an unknown email id a real 404.
const nextConfig: NextConfig = {
  output: "export",
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
