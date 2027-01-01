import { defineConfig, devices } from "@playwright/test";

// By default the tests run against the mock server (e2e/fixtures.ts starts one for
// each worker, on ports 8192 and up). With CONSOLE_URL set they run only
// e2e/real.spec.ts, against the console at that address. Run "npm run build" first.
const real = process.env.CONSOLE_URL;

export default defineConfig({
  testDir: "./e2e",
  testMatch: real ? "real.spec.ts" : "*.spec.ts",
  fullyParallel: true,
  workers: real ? 1 : 4,
  forbidOnly: !!process.env.CI,
  reporter: "list",
  timeout: 30_000,
  use: { ...devices["Desktop Chrome"], baseURL: real, locale: "en-GB", trace: "retain-on-failure" },
});
