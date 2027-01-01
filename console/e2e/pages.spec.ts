import { expect, pagePaths, settled, test } from "./fixtures.ts";

const CHANGE = /create|add|delete|revoke|turn o(n|ff)|replay|save|open to/i;

test.describe("roles", () => {
  test("a viewer sees no change controls", async ({ page, signIn, calls }) => {
    await signIn({ role: "viewer" });
    for (const path of pagePaths) {
      await page.goto(path);
      await settled(page);
      await expect(page.getByRole("button", { name: CHANGE }), path).toHaveCount(0);
      await expect(page.getByRole("link", { name: CHANGE }), path).toHaveCount(0);
      await expect(page.getByRole("main").getByRole("form"), path).toHaveCount(0);
    }
    expect((await calls()).filter((c) => c.method !== "GET")).toEqual([]);
  });

  test("an admin does see them (so the test above can fail)", async ({ page, signIn }) => {
    await signIn();
    for (const path of ["/routes", "/routes?id=acme-orders", "/clients", "/clients?id=partner-1", "/webhooks?view=deliveries", "/webhooks?endpoint=we_demo_gone"]) {
      await page.goto(path);
      await settled(page);
      const controls = page.getByRole("button", { name: CHANGE }).or(page.getByRole("link", { name: CHANGE }));
      await expect(controls.first(), path).toBeVisible();
    }
  });
});

test.describe("every page", () => {
  for (const role of ["admin", "viewer"] as const) {
    test(`loads without console errors or CSP violations as ${role}`, async ({ page, signIn }) => {
      await signIn({ role });
      for (const path of pagePaths) {
        await page.goto(path);
        await settled(page);
      }
      // Moving inside the app loads more files than a fresh visit does.
      await page.goto("/");
      for (const name of ["Routes", "Clients", "Webhooks", "Audit log", "People", "Overview"]) {
        await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name }).click();
        await expect(page.getByRole("heading", { level: 1, name })).toBeFocused();
        await settled(page);
      }
    });
  }

  test("the CSP check does notice a violation", async ({ page, signIn, problems }) => {
    await signIn();
    await page.evaluate(() => {
      const s = document.createElement("script");
      s.textContent = "window.ran = true";
      document.body.append(s);
    });
    await expect.poll(() => problems.filter((p) => p.startsWith("CSP violation: script-src")).length).toBe(1);
    expect(await page.evaluate(() => "ran" in window)).toBe(false);
    problems.length = 0;
  });

  test("the page that does not exist", async ({ page, signIn, expectStatus }) => {
    expectStatus.push(404);
    await signIn();
    await page.goto("/nothing");
    await expect(page.getByRole("heading", { level: 1, name: "This page does not exist" })).toBeVisible();
  });

  test("empty states say what to do next", async ({ page, signIn }) => {
    await signIn({ empty: true });
    await settled(page);
    await expect(page.getByText("No requests in the last hour.")).toBeVisible();
    await expect(page.getByText("No partner has a webhook endpoint yet.")).toBeVisible();
    for (const [path, words] of [
      ["/routes", "The gateway refuses every request until a route matches it. Create the first one."],
      ["/clients", "Add one for your first partner."],
      ["/webhooks", "A partner creates one with its API key"],
      ["/webhooks?view=deliveries", "A delivery appears when your backend publishes an event"],
      ["/audit", "When someone changes a route"],
      ["/clients?id=nobody", "This client does not exist"],
      ["/routes?id=nothing", "This route does not exist"],
      ["/webhooks?endpoint=nothing", "This endpoint does not exist"],
    ] as const) {
      await page.goto(path);
      await settled(page);
      await expect(page.getByRole("main"), path).toContainText(words);
    }
  });

  test("loading is announced", async ({ page, signIn, mock }) => {
    await signIn();
    mock.reset({ delay: 1500 });
    await page.goto("/people");
    await expect(page.getByRole("main").getByRole("status").filter({ hasText: "Loading" }).first()).toBeAttached();
    await settled(page);
  });

  test("an error shows the server's words and the request ID, and can be retried", async ({ page, signIn, mock, expectStatus }) => {
    expectStatus.push(503);
    await signIn();
    for (const [path, operation] of [
      ["/routes", "GET /routes"], ["/clients", "GET /clients"], ["/webhooks", "GET /webhook-endpoints"],
      ["/audit", "GET /audit"], ["/people", "GET /users"], ["/", "GET /traffic"], ["/", "GET /me"],
    ] as const) {
      mock.reset({ fail: { [operation]: 503 } });
      await page.goto(path);
      const alert = page.getByRole("alert").filter({ hasText: "cannot be handled right now" }).first();
      await expect(alert, operation).toContainText(/Request ID: req_[0-9a-f]+/);
      mock.reset();
      // The overview reads the traffic twice, for the charts and for each route.
      const retry = page.getByRole("alert").getByRole("button", { name: "Try again" });
      await expect(retry).toHaveCount(path === "/" && operation === "GET /traffic" ? 2 : 1);
      // Last first, each once: a second click would start that read again.
      for (let i = (await retry.count()) - 1; i >= 0; i--) await retry.nth(i).click();
      await expect(page.getByRole("alert").filter({ hasText: "cannot be handled" }), operation).toHaveCount(0);
    }
  });
});

test.describe("overview", () => {
  test("range and route are in the address and in the requests", async ({ page, signIn, calls }) => {
    await signIn();
    await settled(page);
    await expect(page.locator(".verdict")).toContainText("in the last hour. ");
    await page.getByRole("radio", { name: "7 days" }).click();
    await expect(page.getByRole("radio", { name: "7 days" })).toBeChecked();
    await expect(page).toHaveURL(/range=7d/);
    await page.getByRole("combobox", { name: "Route" }).selectOption("acme-orders");
    await expect(page).toHaveURL(/range=7d&route=acme-orders/);
    await settled(page);
    await expect(page.locator(".verdict")).toContainText("in the last 7 days on acme-orders.");
    expect((await calls()).map((c) => c.path + c.query)).toContain("/traffic?range=7d&route=acme-orders");
  });

  test("the slider and the pointer show one moment, and the table holds every number", async ({ page, signIn }) => {
    await signIn();
    await settled(page);
    const requests = page.locator(".lane").first().locator(".value");
    const total = await requests.textContent();
    await page.getByRole("slider", { name: "Pick a moment" }).focus();
    await page.keyboard.press("ArrowLeft");
    await expect(page.getByText(/^Showing .*, 1 minute/)).toBeVisible();
    await expect(requests).not.toHaveText(total!);
    await page.getByRole("button", { name: "Show total" }).click();
    await expect(requests).toHaveText(total!);

    await page.locator(".lane-plot").first().hover({ position: { x: 200, y: 40 } });
    await expect(requests).not.toHaveText(total!);
    await page.getByRole("heading", { level: 1 }).hover();
    await expect(requests).toHaveText(total!);

    await page.getByText("Show these numbers as a table").click();
    const table = page.getByRole("region", { name: "Traffic as a table" });
    await expect(table.getByRole("row")).toHaveCount(61);
  });
});
