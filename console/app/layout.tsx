import type { Metadata, Viewport } from "next";
import localFont from "next/font/local";
import type { ReactNode } from "react";
import "./globals.css";

// Overpass, SIL Open Font License (app/fonts/OFL.txt). Served from our own address.
const sans = localFont({ src: "./fonts/overpass-latin-wght-normal.woff2", weight: "100 900", variable: "--font-sans", display: "swap" });
const mono = localFont({ src: "./fonts/overpass-mono-latin-wght-normal.woff2", weight: "300 700", variable: "--font-mono", display: "swap" });

export const metadata: Metadata = {
  title: { default: "API gateway console", template: "%s - API gateway console" },
  robots: { index: false, follow: false },
  referrer: "same-origin",
};
export const viewport: Viewport = { colorScheme: "light dark" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`}>
      <body>{children}</body>
    </html>
  );
}
