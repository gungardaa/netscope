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
    page.getByRole("heading", { name: "Reporting a problem" }),
  ).toBeVisible();
  const issueTracker = page.getByRole("link", { name: "Open issue tracker" });
  const configuredIssueTracker = process.env.NETSCOPE_ISSUE_TRACKER_URL;
  if (configuredIssueTracker) {
    await expect(issueTracker).toHaveAttribute(
      "href",
      new URL(configuredIssueTracker).href,
    );
  } else {
    await expect(
      issueTracker.or(
        page.getByText("The public issue tracker is not available yet."),
      ),
    ).toBeVisible();
  }
  await page.goto("/?category=ip");
  await expect(
    page.getByRole("heading", { name: "IP and subnet" }),
  ).toBeVisible();
  await page.goto("/?category=unknown");
  await expect(
    page.getByRole("heading", { name: "Tools", level: 1 }),
  ).toBeVisible();
});
test("restores keyboard focus after closing search and mobile navigation", async ({
  page,
}) => {
  await page.goto("/tools/ip-format-converter");
  const search = page.getByRole("button", { name: "Search tools" });
  await search.focus();
  await search.press("Enter");
  const palette = page.getByRole("dialog", { name: "Search tools" });
  await expect(
    palette.getByRole("combobox", { name: "Find a tool" }),
  ).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(
    palette.getByRole("button", { name: "Close search" }),
  ).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(palette).toHaveCount(0);
  await expect(search).toBeFocused();
  const menu = page.getByRole("button", { name: "Open navigation" });
  if (await menu.isVisible()) {
    await menu.focus();
    await menu.press("Enter");
    const drawer = page.getByRole("dialog", { name: "Navigation" });
    await expect(
      drawer.getByRole("button", { name: "Close navigation" }),
    ).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
    await expect(menu).toBeFocused();
  }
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

  const sidebar = page.locator(".sidebar");
  const allTools = sidebar.getByRole("link", {
    name: "All tools",
    exact: true,
  });
  const linkTop = () =>
    allTools.evaluate((link) => link.getBoundingClientRect().top);
  const initialTop = await linkTop();
  await page.evaluate(() => window.scrollTo(0, 600));
  await expect
    .poll(() => page.evaluate(() => window.scrollY))
    .toBeGreaterThan(300);
  await expect.poll(linkTop).toBe(initialTop);
  await expect(allTools).toBeInViewport();
  await page.emulateMedia({ colorScheme: "dark" });
  await page.screenshot({
    path: info.outputPath("directory-sticky-sidebar.png"),
  });

  await page.setViewportSize({ width: 1024, height: 360 });
  const feedback = sidebar.getByRole("link", { name: "Feedback", exact: true });
  await feedback.focus();
  await expect(feedback).toBeInViewport({ ratio: 1 });
  await expect
    .poll(() => sidebar.evaluate((element) => element.scrollTop))
    .toBeGreaterThan(0);
});
