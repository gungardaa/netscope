import { test, expect } from "@playwright/test";
test("theme, information pages and 404 recovery", async ({ page }) => {
  await page.goto("/");
  const theme = page.getByLabel("Theme", { exact: true });
  await theme.selectOption("dark");
  await page.reload();
  await expect(theme).toHaveValue("dark");
  await expect(page.locator("body")).toHaveCSS(
    "background-color",
    "rgb(10, 10, 10)",
  );
  await theme.selectOption("system");
  await page.goto("/missing-page");
  await page.getByRole("link", { name: "Browse tools" }).click();
  await expect(page).toHaveURL(/\/$/);
  const open = page.getByRole("button", { name: "Open navigation" });
  if (await open.isVisible()) {
    await open.click();
    await page.keyboard.press("Escape");
    await expect(open).toBeFocused();
    await open.click();
  }
  await page.getByRole("link", { name: "Privacy", exact: true }).click();
  await expect(
    page.getByRole("heading", { level: 1, name: "Privacy" }),
  ).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.goto("/about");
  await expect(
    page.getByRole("heading", { name: "About NetScope" }),
  ).toBeVisible();
  await page.goto("/feedback");
  await expect(
    page.getByText("The public issue tracker is not available yet."),
  ).toBeVisible();
  await page.goto("/?category=ip");
  await expect(
    page.getByRole("heading", { name: "IP and subnet" }),
  ).toBeVisible();
  await page.goto("/?category=unknown");
  await expect(
    page.getByRole("heading", { name: "Tools", level: 1 }),
  ).toBeVisible();
});
test("responsive shell stays within all specified widths", async ({
  page,
}, info) => {
  test.skip(info.project.name !== "desktop", "One run checks all widths.");
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("/");
  for (const width of [320, 375, 768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 850 });
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
    await expect(
      page.getByRole("button", { name: "Open navigation" }),
    ).toBeVisible({ visible: width < 1024 });
    if (width === 375 || width === 1440)
      await page.screenshot({
        path: info.outputPath("directory-" + width + ".png"),
      });
  }
});
