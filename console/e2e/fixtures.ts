import { test as base, expect, type Page } from "@playwright/test";
import { startMock } from "../mock/server.mjs";

export interface MockOptions {
  role?: "admin" | "viewer";
  signIn?: "ok" | "not_invited" | "failed";
  empty?: boolean;
  fail?: Record<string, number>;
  delay?: number;
  pageSize?: number;
  hosts?: string[];
}
interface Mock { url: string; reset(o?: MockOptions): void; close(): Promise<void> }
export interface Call { method: string; path: string; query?: string; body?: Record<string, unknown> | null; status: number }

export const test = base.extend<
  { expectStatus: number[]; problems: string[]; signIn: (o?: MockOptions) => Promise<void>; calls: () => Promise<Call[]> },
  { mock: Mock }
>({
  mock: [async ({}, use, info) => {
    const mock: Mock = await startMock({ port: 8192 + info.parallelIndex });
    await use(mock);
    await mock.close();
  }, { scope: "worker" }],
  baseURL: async ({ mock }, use) => use(mock.url),

  /** Statuses that a test provokes on purpose. The browser logs each as an error. */
  expectStatus: async ({}, use) => use([]),

  /** Every test fails on a console error, a CSP violation, or a request to another origin. */
  problems: [async ({ page, mock, expectStatus }, use) => {
    mock.reset();
    const problems: string[] = [];
    await page.addInitScript(() => {
      document.addEventListener("securitypolicyviolation", (e) => console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`));
    });
    page.on("console", (m) => {
      if (m.type() !== "error" && m.type() !== "warning") return;
      const status = /status of (\d+)/.exec(m.text());
      if (status && expectStatus.includes(Number(status[1]))) return;
      problems.push(m.text());
    });
    page.on("pageerror", (e) => problems.push(String(e)));
    page.on("request", (r) => {
      if (!r.url().startsWith(mock.url) && !r.url().startsWith("data:")) problems.push(`request to ${r.url()}`);
    });
    await use(problems);
    expect(problems, "console errors, CSP violations, or foreign requests").toEqual([]);
  }, { auto: true }],

  signIn: async ({ page, mock, problems: _ }, use) => {
    await use(async (options) => {
      mock.reset(options);
      await page.goto("/auth/login");
      await expect(page.getByRole("banner")).toBeVisible();
    });
  },

  calls: async ({ mock, request }, use) => {
    await use(async () => (await request.get(`${mock.url}/__mock/calls`)).json());
  },
});

/** The requests that change something. */
export const changes = async (calls: () => Promise<Call[]>) => (await calls()).filter((c) => c.method !== "GET");

export const pagePaths = [
  "/", "/?range=24h", "/?range=7d&route=acme-orders",
  "/routes", "/routes?id=acme-orders", "/routes?new=1",
  "/clients", "/clients?id=partner-1", "/clients?id=partner-4",
  "/webhooks", "/webhooks?view=deliveries", "/webhooks?endpoint=we_demo_failing", "/webhooks?endpoint=we_demo_gone",
  "/audit", "/people",
];

/** Waits until a page has its data. */
export async function settled(page: Page) {
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await page.waitForLoadState("networkidle");
  await expect(page.locator(".bones")).toHaveCount(0);
  await expect(page.locator(".dim")).toHaveCount(0);
}

export { expect };
