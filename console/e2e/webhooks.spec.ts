import { changes, expect, settled, test } from "./fixtures.ts";

const hostile = "https://partner-3.test/hooks/<img src=x onerror=alert(1)>";

test.describe("webhooks", () => {
  test("the overview names each endpoint that was turned off or is failing, and why", async ({ page, signIn }) => {
    await signIn();
    await settled(page);
    const attention = page.getByRole("region", { name: "Needs attention" });
    await expect(attention).toContainText("3 webhook endpoints failing or turned off");
    const items = attention.getByRole("listitem");
    await expect(items).toHaveCount(3);
    // Failing first: it can still be saved.
    await expect(items.nth(0)).toContainText(/Failing.*partner-2.*Deliveries have failed since/s);
    await expect(items.filter({ hasText: "partner-3" })).toContainText("410 Gone");
    await expect(items.filter({ hasText: "partner-4" })).toContainText("turned off together with its client");
    await expect(attention).not.toContainText("partner-1");
    await items.filter({ hasText: "partner-3" }).getByRole("link").click();
    await expect(page).toHaveURL(/\/webhooks\?endpoint=we_demo_gone$/);
    await expect(page.locator(".note")).toContainText("410 Gone");
  });

  test("a partner's address is only text", async ({ page, signIn }) => {
    await signIn();
    for (const path of ["/", "/webhooks", "/webhooks?endpoint=we_demo_gone"]) {
      await page.goto(path);
      await settled(page);
      await expect(page.getByText(hostile, { exact: true }).first(), path).toBeVisible();
      await expect(page.locator("main img"), path).toHaveCount(0);
      await expect(page.locator('a[href*="partner-3.test"]'), path).toHaveCount(0);
    }
  });

  test("turning an endpoint off and deleting it ask first; turning it on does not", async ({ page, signIn, calls }) => {
    await signIn();
    await page.goto("/webhooks?endpoint=we_demo_orders");
    await settled(page);
    await page.getByRole("button", { name: "Turn off endpoint" }).click();
    const off = page.getByRole("dialog", { name: "Turn off endpoint we_demo_orders?" });
    await expect(off).toContainText("https://hooks.partner-1.test/webhooks/orders");
    await off.getByRole("button", { name: "Cancel" }).click();
    expect(await changes(calls)).toEqual([]);
    await page.getByRole("button", { name: "Turn off endpoint" }).click();
    await off.getByRole("button", { name: "Turn off endpoint" }).click();
    await expect(page.locator(".note.warn")).toContainText("The partner cannot turn it back on.");
    await expect(page.getByRole("button", { name: /^Replay/ })).toHaveCount(0);

    await page.getByRole("button", { name: "Turn on endpoint" }).click();
    await expect(page.getByRole("button", { name: "Turn off endpoint" })).toBeVisible();

    await page.getByRole("button", { name: "Delete endpoint" }).click();
    const del = page.getByRole("dialog", { name: "Delete endpoint we_demo_orders?" });
    await expect(del).toContainText("also deletes its delivery history");
    expect(await changes(calls)).toHaveLength(2);
    await del.getByRole("button", { name: "Delete endpoint" }).click();
    await expect(page).toHaveURL(/\/webhooks$/);
    await expect(page.getByRole("status").filter({ hasText: "Deleted endpoint we_demo_orders." })).toBeVisible();
    await expect(page.getByRole("link", { name: "we_demo_orders" })).toHaveCount(0);
    expect((await changes(calls)).map((c) => `${c.method} ${c.path}`)).toEqual([
      "POST /webhook-endpoints/we_demo_orders/disable", "POST /webhook-endpoints/we_demo_orders/enable", "DELETE /webhook-endpoints/we_demo_orders",
    ]);
  });

  test("attempts are shown, and a failed delivery can be replayed", async ({ page, signIn, calls }) => {
    await signIn();
    await page.goto("/webhooks?endpoint=we_demo_failing");
    await settled(page);
    await page.getByRole("combobox", { name: "Show" }).selectOption("failed");
    await settled(page);
    const first = page.getByRole("button", { name: /^Show attempts of delivery/ }).first();
    const id = (await first.textContent())!.split(" ").at(-1)!;
    await first.click();
    const attempts = page.getByRole("table", { name: `Attempts of delivery ${id}` });
    await expect(attempts).toContainText("No answer in time");
    await expect(attempts).toContainText("503");
    await page.getByRole("button", { name: `Replay delivery ${id}` }).click();
    await expect(page.getByRole("status").filter({ hasText: `Replayed delivery ${id}.` })).toBeVisible();
    expect((await changes(calls)).map((c) => c.path)).toEqual([`/deliveries/${id}/replay`]);
    await expect(page.getByRole("button", { name: `Replay delivery ${id}` })).toHaveCount(0);
  });

  test("long lists grow with Show more", async ({ page, signIn }) => {
    await signIn({ pageSize: 10 });
    await page.goto("/webhooks?view=deliveries");
    await settled(page);
    const rows = page.getByRole("button", { name: /^Show attempts/ });
    for (const n of [10, 20, 30, 32]) {
      await expect(rows).toHaveCount(n);
      if (n < 32) await page.getByRole("button", { name: "Show more" }).click();
    }
    await expect(page.getByRole("button", { name: "Show more" })).toHaveCount(0);

    await page.goto("/audit");
    await settled(page);
    await expect(page.locator(".log > li")).toHaveCount(6);
  });
});
