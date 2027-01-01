// Against a running console with Dex: CONSOLE_URL=http://localhost:8090 DEX_PASSWORD=... npx playwright test
// The users must be invited (admin@acme.test as admin, viewer@acme.test as viewer).
// It only reads, then signs out, so it changes no data of the tenant.
import { expect, test, type Page } from "@playwright/test";

test.skip(!process.env.CONSOLE_URL, "set CONSOLE_URL to run against a real console");

async function signIn(page: Page, email: string) {
  const password = process.env.DEX_PASSWORD;
  if (!password) throw new Error("set DEX_PASSWORD");
  await page.goto("/signin");
  await page.getByRole("link", { name: "Sign in" }).click();
  await page.locator('input[name="login"]').fill(email);
  await page.locator('input[name="password"]').fill(password);
  await page.locator('button[type="submit"]').click();
  await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
}

const sections = ["Overview", "Routes", "Clients", "Webhooks", "Audit log", "People"];
const CHANGE = /create route|add client|create key|delete|revoke|turn o(n|ff)|replay/i;

for (const [email, admin] of [["admin@acme.test", true], ["viewer@acme.test", false]] as const) {
  test(`${email} signs in through Dex, reads every page, and signs out`, async ({ page }) => {
    const problems: string[] = [];
    await page.addInitScript(() => {
      document.addEventListener("securitypolicyviolation", (e) => console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`));
    });
    // Only our own pages: Dex's login page is not ours to judge.
    const ours = () => page.url().startsWith(process.env.CONSOLE_URL!);
    page.on("console", (m) => { if (m.type() === "error" && ours()) problems.push(m.text()); });
    page.on("pageerror", (e) => problems.push(String(e)));

    await signIn(page, email);
    await expect(page.getByText(email)).toBeVisible();
    for (const name of sections) {
      await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name }).click();
      await expect(page.getByRole("heading", { level: 1, name })).toBeVisible();
      await page.waitForLoadState("networkidle");
      await expect(page.getByRole("main").getByRole("alert")).toHaveCount(0);
      if (!admin) await expect(page.getByRole("button", { name: CHANGE })).toHaveCount(0);
    }
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Clients" }).click();
    await expect(page.getByRole("button", { name: "Add client" })).toHaveCount(admin ? 1 : 0);

    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(/\/signin$/);
    expect(problems).toEqual([]);
    await page.goto("/routes");
    await expect(page).toHaveURL(/\/signin$/);
  });
}
