import type { Metadata } from "next"
import { Atkinson_Hyperlegible_Mono, Atkinson_Hyperlegible_Next } from "next/font/google"

import "./globals.css"

// next/font downloads the fonts at build time and serves them from this app, so the browser
// never asks Google for them. Why these two: app/globals.css.
const sans = Atkinson_Hyperlegible_Next({ subsets: ["latin"], variable: "--font-atkinson-sans" })
const mono = Atkinson_Hyperlegible_Mono({ subsets: ["latin"], variable: "--font-atkinson-mono" })

export const metadata: Metadata = {
  title: "Litir Triage",
  description: "Phishing triage for SigKollect, a fictional payments company.",
}

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`}>
      <body className="min-h-dvh antialiased">{children}</body>
    </html>
  )
}
