import { changes, expect, settled, test } from "./fixtures.ts";

test.describe("routes", () => {
  test("an admin creates, opens to anyone, and deletes a route", async ({ page, signIn, calls }) => {
    await signIn();
    await page.goto("/routes");
    await settled(page);
    await page.getByRole("link", { name: "Create route" }).click();
    await page.getByRole("textbox", { name: "Route ID" }).fill("acme-stock");
    await page.getByRole("textbox", { name: "Path", exact: true }).fill("/stock");
    await page.getByRole("radio", { name: /Clients with a scope/ }).check();
    await page.getByRole("textbox", { name: "Scopes" }).fill("stock:read");
    await page.getByRole("textbox", { name: "Address" }).fill("https://stock.backend.test");
    await page.getByRole("button", { name: "Create route" }).click();
    await expect(page).toHaveURL(/\/routes$/);
    await expect(page.getByRole("status").filter({ hasText: "Created route acme-stock." })).toBeVisible();
    // Numbers left empty are not sent, so that the server's defaults apply.
    expect((await changes(calls))[0]!.body).toEqual({
      id: "acme-stock", host: "api.acme.test", path_prefix: "/stock", policy: "protected", scopes: ["stock:read"],
      redis_down: "auto", backend: "https://stock.backend.test", health_path: "",
    });

    await page.getByRole("link", { name: "acme-stock" }).click();
    await page.getByRole("radio", { name: /Anyone/ }).check();
    await page.getByRole("button", { name: "Save route" }).click();
    const open = page.getByRole("dialog", { name: "Open route acme-stock to anyone?" });
    await expect(open).toContainText("without a key");
    expect(await changes(calls)).toHaveLength(1);
    await open.getByRole("button", { name: "Open to anyone" }).click();
    await expect(page).toHaveURL(/\/routes$/);

    await page.getByRole("link", { name: "acme-stock" }).click();
    await page.getByRole("button", { name: "Delete route" }).click();
    const ask = page.getByRole("dialog", { name: "Delete route acme-stock?" });
    await expect(ask).toContainText("api.acme.test/stock");
    await expect(ask).toContainText("404");
    await ask.getByRole("button", { name: "Cancel" }).click();
    expect(await changes(calls)).toHaveLength(2);
    await page.getByRole("button", { name: "Delete route" }).click();
    await ask.getByRole("button", { name: "Delete route" }).click();
    await expect(page.getByRole("status").filter({ hasText: "Deleted route acme-stock." })).toBeVisible();
    await expect(page.getByRole("link", { name: "acme-stock" })).toHaveCount(0);
    expect((await changes(calls)).map((c) => `${c.method} ${c.path}`)).toEqual(["POST /routes", "PUT /routes/acme-stock", "DELETE /routes/acme-stock"]);
  });

  test.describe("refusals", () => {
    test.use({ expectStatus: [400, 409] });

    test("a validation error is shown at its field, with the request ID", async ({ page, signIn }) => {
      await signIn();
      await page.goto("/routes?new=1");
      await settled(page);
      await page.getByRole("textbox", { name: "Route ID" }).fill("acme-stock");
      await page.getByRole("textbox", { name: "Path", exact: true }).fill("stock");
      await page.getByRole("radio", { name: /Clients with a scope/ }).check();
      await page.getByRole("textbox", { name: "Address" }).fill("https://stock.backend.test/v2");
      await page.getByRole("button", { name: "Create route" }).click();

      const alert = page.getByRole("form", { name: "New route" }).getByRole("alert");
      await expect(alert).toContainText('route "acme-stock": path_prefix: "stock" must start with "/"');
      await expect(alert).toContainText("a protected route must list at least one scope");
      await expect(alert).toContainText("backend: must not contain a path");
      await expect(alert).toContainText(/Request ID: req_[0-9a-f]+/);
      for (const name of ["Path", "Scopes", "Address"]) await expect(page.getByRole("textbox", { name, exact: true })).toHaveAttribute("aria-invalid", "true");
      await expect(page.getByRole("textbox", { name: "Route ID" })).not.toHaveAttribute("aria-invalid", "true");
      // What was typed is still there.
      await expect(page.getByRole("textbox", { name: "Path", exact: true })).toHaveValue("stock");
      await expect(page).toHaveURL(/new=1/);
    });

    test("a host that is not assigned is explained", async ({ page, signIn, mock }) => {
      await signIn();
      await page.goto("/routes?new=1");
      await settled(page);
      await page.getByRole("textbox", { name: "Route ID" }).fill("acme-stock");
      await page.getByRole("textbox", { name: "Path", exact: true }).fill("/stock");
      await page.getByRole("radio", { name: /Anyone/ }).check();
      await page.getByRole("textbox", { name: "Address" }).fill("https://stock.backend.test");
      mock.reset({ hosts: ["other.acme.test"] });
      await page.getByRole("button", { name: "Create route" }).click();
      await expect(page.getByRole("alert").filter({ hasText: "not assigned to your company" })).toBeVisible();
    });
  });
});
