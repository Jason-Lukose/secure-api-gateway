// Width, keyboard, and names of controls. Contrast is checked in contrast.spec.ts.
import { expect, pagePaths, settled, test } from "./fixtures.ts";
import type { Page } from "@playwright/test";

const overflow = (page: Page) => page.evaluate(() => {
  const d = document.documentElement;
  return d.scrollWidth - d.clientWidth;
});

test.describe("at 375 px", () => {
  test.use({ viewport: { width: 375, height: 740 }, hasTouch: true });

  test("no page scrolls sideways", async ({ page, signIn }) => {
    await signIn();
    for (const path of [...pagePaths, "/signin?error=not_invited"]) {
      await page.goto(path);
      await settled(page);
      expect(await overflow(page), path).toBe(0);
    }
  });

  test("opened parts and dialogs fit too", async ({ page, signIn }) => {
    await signIn();
    await settled(page);
    await page.getByRole("button", { name: "Menu" }).click();
    await expect(page.getByRole("link", { name: "People" })).toBeVisible();
    await page.getByText("Show these numbers as a table").click();
    expect(await overflow(page)).toBe(0);

    await page.goto("/webhooks?view=deliveries");
    await settled(page);
    await page.getByRole("button", { name: /^Show attempts/ }).first().click();
    await settled(page);
    expect(await overflow(page)).toBe(0);

    await page.goto("/clients?id=partner-1");
    await settled(page);
    await page.getByRole("button", { name: "Create key" }).click();
    await page.getByRole("checkbox", { name: "orders:read" }).check();
    await page.getByRole("dialog").getByRole("button", { name: "Create key" }).click();
    const dialog = page.getByRole("dialog", { name: "New key for partner-1" });
    await expect(dialog).toBeVisible();
    const box = (await dialog.boundingBox())!;
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(375);
    expect(await dialog.evaluate((d) => d.scrollWidth - d.clientWidth)).toBe(0);
    expect(await overflow(page)).toBe(0);
  });
});

test("the menu button is only for narrow screens", async ({ page, signIn }) => {
  await signIn();
  await settled(page);
  await expect(page.getByRole("button", { name: "Menu" })).toBeHidden();
  await expect(page.getByRole("link", { name: "People" })).toBeVisible();
  await page.setViewportSize({ width: 375, height: 740 });
  await expect(page.getByRole("button", { name: "Menu" })).toBeVisible();
  await expect(page.getByRole("link", { name: "People" })).toBeHidden();
});

test.describe("keyboard", () => {
  test("a dialog opens, keeps focus, closes with Escape, and gives focus back", async ({ page, signIn, calls }) => {
    await signIn();
    await page.goto("/clients?id=partner-1");
    await settled(page);
    const opener = page.getByRole("button", { name: "Turn off client" });
    await opener.focus();
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog");
    // The harmless button has focus, so Enter cannot change anything by accident.
    await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
    for (let i = 0; i < 6; i++) {
      await page.keyboard.press("Tab");
      // The browser may move focus to its own bar, never to the page behind.
      expect(await page.evaluate(() => document.activeElement === document.body || !!document.activeElement?.closest("dialog"))).toBe(true);
    }
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
    await expect(opener).toBeFocused();
    expect((await calls()).filter((c) => c.method !== "GET")).toEqual([]);
  });

  test("the first Tab offers to skip the menu, and focus is visible", async ({ page, signIn }) => {
    await signIn();
    await settled(page);
    await page.keyboard.press("Tab");
    const skip = page.getByRole("link", { name: "Skip to content" });
    await expect(skip).toBeFocused();
    await expect(skip).toBeInViewport();
    await page.keyboard.press("Tab");
    expect(await page.evaluate(() => getComputedStyle(document.activeElement!).outlineStyle)).not.toBe("none");
  });

  test("every control has a name", async ({ page, signIn }) => {
    await signIn();
    for (const path of pagePaths) {
      await page.goto(path);
      await settled(page);
      const unnamed = await page.locator("a, button, input, select, textarea").evaluateAll((all) => all.filter((el) => {
        const e = el as HTMLInputElement;
        const name = e.getAttribute("aria-label") || (e.labels && [...e.labels].map((l) => l.textContent).join("")) || (["A", "BUTTON"].includes(e.tagName) ? e.textContent : "");
        return !name?.trim();
      }).map((e) => e.outerHTML.slice(0, 120)));
      expect(unnamed, path).toEqual([]);
      await expect(page.getByRole("heading", { level: 1 }), path).toHaveCount(1);
    }
  });
});
