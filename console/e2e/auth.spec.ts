import { changes, expect, settled, test } from "./fixtures.ts";

test.describe("sign-in and sign-out", () => {
  test.use({ expectStatus: [401] });

  test("without a session every page leads to sign-in", async ({ page }) => {
    for (const path of ["/", "/routes", "/clients?id=partner-1", "/webhooks", "/audit", "/people"]) {
      await page.goto(path);
      await expect(page, path).toHaveURL(/\/signin$/);
    }
  });

  test("a session that ends while the page is open leads to sign-in", async ({ page, signIn, context }) => {
    await signIn();
    await settled(page); // a request still under way would lead to sign-in before the click
    await context.clearCookies();
    await page.getByRole("link", { name: "Audit log" }).click();
    await expect(page).toHaveURL(/\/signin$/);
  });

  test("the sign-in button goes to the server, and sign-out is a POST", async ({ page, calls }) => {
    await page.goto("/signin");
    await page.getByRole("link", { name: "Sign in" }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
    await settled(page);

    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(/\/signin$/);
    expect(await changes(calls)).toEqual([{ method: "POST", path: "/auth/logout", status: 204 }]);
    await page.goto("/routes");
    await expect(page).toHaveURL(/\/signin$/);
  });

  for (const [code, words] of [["not_invited", "This account has no access."], ["failed", "Sign-in did not work."]] as const) {
    test(`a refused sign-in says why: ${code}`, async ({ page, mock }) => {
      mock.reset({ signIn: code });
      await page.goto("/signin");
      await expect(page.locator(".note")).toHaveCount(0);
      await page.getByRole("link", { name: "Sign in" }).click();
      await expect(page).toHaveURL(new RegExp(`/signin\\?error=${code}$`));
      await expect(page.getByRole("main").getByRole("alert")).toContainText(words);
    });
  }
});
