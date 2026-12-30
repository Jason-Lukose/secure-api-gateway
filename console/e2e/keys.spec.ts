import { changes, expect, settled, test } from "./fixtures.ts";

const KEY = /gwk_[a-z2-7]{16}_[a-z2-7]{52}/;

test.describe("API keys and clients", () => {
  test.use({ permissions: ["clipboard-read", "clipboard-write"] });

  test("an admin creates a key and sees it once", async ({ page, signIn, calls }) => {
    const logged: string[] = [];
    page.on("console", (m) => logged.push(m.text()));
    await signIn();
    await page.goto("/clients?id=partner-1");
    await settled(page);

    await page.getByRole("button", { name: "Create key" }).click();
    const form = page.getByRole("dialog", { name: "Create key for partner-1" });
    await form.getByRole("checkbox", { name: "orders:read" }).check();
    await form.getByRole("button", { name: "Create key" }).click();

    const shown = page.getByRole("dialog", { name: "New key for partner-1" });
    await expect(shown).toContainText("It cannot be shown again.");
    const key = await shown.getByRole("textbox", { name: "Key" }).inputValue();
    expect(key).toMatch(KEY);
    await expect(shown.getByRole("button", { name: "Copy key" })).toBeFocused();
    await shown.getByRole("button", { name: "Copy key" }).click();
    await expect(shown.getByRole("status")).toHaveText("Copied.");
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(key);

    const sent = (await changes(calls))[0]!.body!;
    expect(sent.client_id).toBe("partner-1");
    expect(sent.scopes).toEqual(["orders:read"]);
    expect(Math.round((Date.parse(sent.expires_at as string) - Date.now()) / 86_400_000)).toBe(90);

    await shown.getByRole("button", { name: "Close" }).click();
    await expect(page.getByRole("dialog")).toHaveCount(0);
    const secret = key.split("_")[2]!;
    const everywhere = () => page.evaluate(() => [
      document.documentElement.outerHTML, location.href, JSON.stringify(history.state), document.cookie,
      JSON.stringify({ ...localStorage }), JSON.stringify({ ...sessionStorage }),
      ...Array.from(document.querySelectorAll("input, textarea"), (e) => (e as HTMLInputElement).value),
    ].join("\n"));
    expect(await everywhere()).not.toContain(secret);
    expect(logged.join("\n")).not.toContain(secret);
    // The new key is in the list by its ID, without the secret.
    await expect(page.getByRole("cell", { name: key.split("_")[1]!, exact: true })).toBeVisible();

    await page.reload();
    await settled(page);
    expect(await everywhere()).not.toContain(secret);
  });

  test("closing a key that was not copied asks once, by button and by Escape", async ({ page, signIn }) => {
    await signIn();
    await page.goto("/clients?id=partner-1");
    await settled(page);
    for (const leave of ["button", "escape"]) {
      await page.getByRole("button", { name: "Create key" }).click();
      await page.getByRole("checkbox", { name: "orders:read" }).check();
      await page.getByRole("dialog").getByRole("button", { name: "Create key" }).click();
      const shown = page.getByRole("dialog", { name: "New key for partner-1" });
      await expect(shown).toBeVisible();
      if (leave === "button") await shown.getByRole("button", { name: "Close" }).click();
      else await page.keyboard.press("Escape");
      await expect(shown.getByRole("alert")).toContainText("You have not copied the key.");
      await shown.getByRole("button", { name: "Close without copying" }).click();
      await expect(page.getByRole("dialog")).toHaveCount(0);
    }
  });

  test("a key needs a scope", async ({ page, signIn, calls }) => {
    await signIn();
    await page.goto("/clients?id=partner-1");
    await settled(page);
    await page.getByRole("button", { name: "Create key" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Create key" }).click();
    await expect(page.getByRole("dialog").getByRole("alert")).toContainText("Pick at least one scope.");
    expect(await changes(calls)).toEqual([]);
  });

  test("revoking a key needs confirmation", async ({ page, signIn, calls }) => {
    await signIn();
    await page.goto("/clients?id=partner-1");
    await settled(page);
    const revoke = page.getByRole("button", { name: "Revoke key demoidaaaaaaaaa1" });
    await revoke.click();
    const ask = page.getByRole("dialog", { name: "Revoke key demoidaaaaaaaaa1?" });
    await expect(ask).toContainText("Gateways refuse this key within 10 seconds.");
    await ask.getByRole("button", { name: "Cancel" }).click();
    expect(await changes(calls)).toEqual([]);

    await revoke.click();
    await ask.getByRole("button", { name: "Revoke key" }).click();
    await expect(page.getByRole("status").filter({ hasText: "Revoked key demoidaaaaaaaaa1." })).toBeVisible();
    await expect(revoke).toHaveCount(0);
    expect((await changes(calls)).map((c) => c.path)).toEqual(["/keys/demoidaaaaaaaaa1/revoke"]);
  });

  test("turning off a client needs confirmation", async ({ page, signIn, calls }) => {
    await signIn();
    await page.goto("/clients?id=partner-1");
    await settled(page);
    await page.getByRole("button", { name: "Turn off client" }).click();
    const ask = page.getByRole("dialog", { name: "Turn off client partner-1?" });
    await expect(ask).toContainText("within 10 seconds");
    await expect(ask).toContainText("its webhooks stop");
    expect(await changes(calls)).toEqual([]);
    await page.keyboard.press("Escape");
    await expect(ask).toHaveCount(0);
    expect(await changes(calls)).toEqual([]);

    await page.getByRole("button", { name: "Turn off client" }).click();
    await ask.getByRole("button", { name: "Turn off client" }).click();
    await expect(page.getByRole("button", { name: "Turn on client" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Create key" })).toBeDisabled();
    await expect(page.getByRole("cell", { name: "Refused: client is off" })).toBeVisible();
    expect((await changes(calls)).map((c) => c.path)).toEqual(["/clients/partner-1/disable"]);
  });

  test("adding a client opens it; a taken ID is shown with its request ID", async ({ page, signIn }) => {
    await signIn();
    await page.goto("/clients");
    await settled(page);
    await page.getByRole("button", { name: "Add client" }).click();
    const form = page.getByRole("dialog", { name: "Add client" });
    await expect(form.getByRole("textbox", { name: "Client ID" })).toBeFocused();
    await form.getByRole("textbox", { name: "Client ID" }).fill("partner-7");
    await form.getByRole("button", { name: "Add client" }).click();
    await expect(page).toHaveURL(/\/clients\?id=partner-7$/);
    await expect(page.getByRole("heading", { level: 1, name: "partner-7" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "No keys yet" })).toBeVisible();
    await expect(page.getByRole("status").filter({ hasText: "Added client partner-7." })).toBeVisible();
  });

  test.describe("refusals", () => {
    test.use({ expectStatus: [403, 409] });

    test("a taken client ID is shown with its request ID", async ({ page, signIn }) => {
      await signIn();
      await page.goto("/clients");
      await settled(page);
      await page.getByRole("button", { name: "Add client" }).click();
      const form = page.getByRole("dialog", { name: "Add client" });
      await form.getByRole("textbox", { name: "Client ID" }).fill("partner-1");
      await form.getByRole("button", { name: "Add client" }).click();
      await expect(form.getByRole("alert")).toContainText("This ID is already in use.");
      await expect(form.getByRole("alert")).toContainText(/Request ID: req_[0-9a-f]+/);
    });

    test("an admin who became a viewer is told, and loses the buttons", async ({ page, signIn, mock }) => {
      await signIn();
      await page.goto("/clients?id=partner-1");
      await settled(page);
      await page.getByRole("button", { name: "Turn off client" }).click();
      mock.reset({ role: "viewer" });
      const ask = page.getByRole("dialog");
      await ask.getByRole("button", { name: "Turn off client" }).click();
      await expect(ask.getByRole("alert")).toContainText("Your role does not allow this.");
      await expect(page.getByText("Viewer: can look, not change")).toBeAttached();
      await ask.getByRole("button", { name: "Cancel" }).click();
      await expect(page.getByRole("button", { name: "Turn off client" })).toHaveCount(0);
      // The page did not pretend that the change happened.
      await expect(page.locator(".head").getByText("On", { exact: true })).toBeVisible();
    });
  });
});
