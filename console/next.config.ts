import type { NextConfig } from "next";
import { PHASE_DEVELOPMENT_SERVER } from "next/constants.js";

// The build is static files only (out/). `npm run dev` also needs the API, so there
// Next forwards those paths to the mock server.
export default function config(phase: string): NextConfig {
  const common: NextConfig = {
    reactStrictMode: true,
    poweredByHeader: false,
    // Without this, "next dev" writes instruction files for coding tools into this folder.
    agentRules: false,
    experimental: { agentUpgrade: false },
    // Otherwise a lock file higher up on the machine can move the project root.
    turbopack: { root: import.meta.dirname },
    // `npm run typecheck` checks types.
    typescript: { ignoreBuildErrors: true },
  };
  if (phase !== PHASE_DEVELOPMENT_SERVER) return { ...common, output: "export" };
  const api = process.env.MOCK_URL ?? "http://127.0.0.1:8190";
  return {
    ...common,
    rewrites: async () => [
      { source: "/api/:path*", destination: `${api}/api/:path*` },
      { source: "/auth/:path*", destination: `${api}/auth/:path*` },
      { source: "/__mock/:path*", destination: `${api}/__mock/:path*` },
    ],
  };
}
