// WCAG 2.1 AA for text: 4.5:1, or 3:1 when large. It reads the colours that the
// browser computed, so it covers text on any background in light and dark.
import { expect, pagePaths, settled, test } from "./fixtures.ts";
import type { Page } from "@playwright/test";

const poor = (page: Page) => page.evaluate(() => {
  const canvas = document.createElement("canvas").getContext("2d", { willReadFrequently: true })!;
  const rgba = (c: string) => {
    canvas.clearRect(0, 0, 1, 1);
    canvas.fillStyle = c;
    canvas.fillRect(0, 0, 1, 1);
    const [r = 0, g = 0, b = 0, a = 0] = canvas.getImageData(0, 0, 1, 1).data;
    return [r, g, b, a / 255];
  };
  const lum = (c: number[]) => {
    const [r = 0, g = 0, b = 0] = c.slice(0, 3).map((v) => (v / 255 <= 0.03928 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const background = (el: Element | null): number[] => {
    for (; el; el = el.parentElement) {
      const c = rgba(getComputedStyle(el).backgroundColor);
      if (c[3]! > 0.9) return c;
    }
    return rgba(getComputedStyle(document.body).backgroundColor);
  };
  const found: string[] = [];
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    const el = n.parentElement!;
    if (!n.textContent!.trim() || el.closest(".sr, script, style, option, [disabled], .skip, next-route-announcer")) continue;
    const box = el.getBoundingClientRect();
    if (box.width <= 1 || box.height <= 1) continue;
    const style = getComputedStyle(el);
    const svg = el instanceof SVGElement;
    const [a, b] = [lum(rgba(svg ? style.fill : style.color)), lum(background(el))];
    const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    const size = parseFloat(style.fontSize);
    const large = size >= 24 || (size >= 18.66 && Number(style.fontWeight) >= 700);
    if (ratio < (large ? 3 : 4.5)) found.push(`${ratio.toFixed(2)} "${n.textContent!.trim().slice(0, 40)}" <${el.tagName.toLowerCase()} class="${el.getAttribute("class") ?? ""}">`);
  }
  return found;
});

for (const scheme of ["light", "dark"] as const) {
  test.describe(scheme, () => {
    test.use({ colorScheme: scheme });

    test(`text contrast is at least AA in ${scheme}`, async ({ page, signIn }) => {
      await signIn();
      for (const path of [...pagePaths, "/signin?error=failed"]) {
        await page.goto(path);
        await settled(page);
        expect(await poor(page), path).toEqual([]);
      }
      await page.goto("/clients?id=partner-1");
      await settled(page);
      await page.getByRole("button", { name: "Turn off client" }).click();
      expect(await poor(page), "dialog").toEqual([]);
    });
  });
}
