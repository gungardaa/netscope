import { readFile } from "node:fs/promises";
import { expect, test, type Page } from "@playwright/test";

const storageKey = "netscope-workspace-v1";

function readWorkspace(page: Page) {
  return page.evaluate(
    (key) => JSON.parse(localStorage.getItem(key) ?? "{}"),
    storageKey,
  );
}

test("keeps favorites on a centered dedicated page and clears browser preferences", async ({
  page,
}, info) => {
  if (info.project.name === "desktop") {
    await page.setViewportSize({ width: 1440, height: 620 });
    await page.emulateMedia({ colorScheme: "dark" });
  }
  await page.goto("/");
  const menu = page.getByRole("button", { name: "Open navigation" });
  const mobile = await menu.isVisible();
  if (mobile) await menu.click();
  const favoritesLink = page.getByRole("link", {
    name: "Favorites",
    exact: true,
  });
  await favoritesLink.click();
  await expect(page).toHaveURL("/favorites");
  await expect(
    page.getByRole("heading", { level: 1, name: "Favorites" }),
  ).toBeFocused();
  if (mobile) await menu.click();
  await expect(favoritesLink).toHaveAttribute("aria-current", "page");
  if (mobile) await page.keyboard.press("Escape");
  const emptyFavorites = page.getByRole("region", { name: "No favorites yet" });
  await expect(emptyFavorites).toBeVisible();
  expect(
    await emptyFavorites.evaluate((panel) => {
      const { left, right } = panel.getBoundingClientRect();
      const main = panel.closest("main")!.getBoundingClientRect();
      return Math.abs(left - main.left - (main.right - right));
    }),
  ).toBeLessThan(1);
  await page.screenshot({ path: info.outputPath("favorites-empty.png") });
  await page.getByRole("link", { name: "Browse tools" }).click();
  await page.getByRole("link", { name: /^Security Headers/ }).click();
  await page.getByLabel("Theme", { exact: true }).selectOption("dark");
  const star = page.getByRole("button", { name: "Favorite", exact: true });
  await expect(star).toBeEnabled();
  await expect(star.locator("svg")).toHaveCSS("fill", "none");
  expect(await readWorkspace(page)).toEqual({});
  await star.click();
  await expect(star).toHaveAttribute("aria-pressed", "true");
  await expect(star.locator("svg")).toHaveCSS("fill", "rgb(251, 191, 36)");
  await page.getByRole("link", { name: "NetScope", exact: true }).click();
  await expect(page).toHaveURL("/");
  await page.reload();
  const main = page.getByRole("main");
  await expect(
    main.getByRole("heading", { name: "Tool directory" }),
  ).toBeVisible();
  await expect(main.getByText(/^(Favorites|Recently used)$/i)).toHaveCount(0);
  expect(await readWorkspace(page)).toEqual({
    favorites: ["S01"],
    history: [],
    historyEnabled: false,
  });
  if (mobile) await menu.click();
  await favoritesLink.click();
  await expect(page).toHaveURL("/favorites");
  await page.reload();
  await expect(
    page.getByRole("main").getByRole("link", { name: /^Security Headers/ }),
  ).toHaveAttribute("href", "/tools/security-headers");
  await page.screenshot({ path: info.outputPath("favorites-list.png") });

  if (mobile) await menu.click();
  await page.getByRole("link", { name: "Workspace", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Clear recent tools" }),
  ).toHaveCount(0);
  const dialog = page.getByRole("alertdialog");
  const clearFavorites = page.getByRole("button", {
    name: "Clear favorites",
    exact: true,
  });
  await clearFavorites.click();
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(clearFavorites).toBeFocused();
  expect(await readWorkspace(page)).toMatchObject({ favorites: ["S01"] });
  await page.getByRole("button", { name: "Clear all NetScope data" }).click();
  await expect(dialog).toHaveAccessibleDescription(
    /saved summaries, favorites, and NetScope preferences/,
  );
  const clearAll = dialog.getByRole("button", { name: "Clear all data" });
  await expect(clearAll).toHaveCSS("background-color", "rgb(185, 28, 28)");
  await page.screenshot({ path: info.outputPath("clear-data.png") });
  await clearAll.click();
  await expect(dialog).toBeHidden();
  expect(await page.evaluate(() => Object.keys(localStorage))).toEqual([]);
  await expect(page.getByLabel("Theme", { exact: true })).toHaveValue("system");
  if (mobile) await menu.click();
  await favoritesLink.click();
  await expect(emptyFavorites).toBeVisible();
});

test("uses the same SVG in the header and as the favicon", async ({
  page,
  request,
}) => {
  await page.goto("/");
  const brand = page
    .getByRole("link", { name: "NetScope", exact: true })
    .locator("img");
  await expect(brand).toHaveJSProperty("complete", true);
  expect(
    await brand.evaluate((image: HTMLImageElement) => image.naturalWidth),
  ).toBeGreaterThan(0);
  const favicon = page.locator('head link[rel="icon"]');
  await expect(favicon).toHaveAttribute("type", "image/svg+xml");
  const headerImage = await request.get((await brand.getAttribute("src"))!);
  const tabImage = await request.get((await favicon.getAttribute("href"))!);
  expect(headerImage.ok() && tabImage.ok()).toBe(true);
  expect(await tabImage.text()).toBe(await headerImage.text());
});

test("saves only chosen summaries, exports matching evidence, and allows deleting history", async ({
  page,
}, info) => {
  await page.goto("/tools/security-headers");
  const headers = page.getByLabel("Response headers");
  await headers.fill(
    "Strict-Transport-Security: max-age=3600\nAuthorization: Bearer private-header-fixture",
  );
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page.getByRole("region", { name: "Result" })).toContainText(
    "A positive max-age was supplied.",
  );
  expect(await readWorkspace(page)).toEqual({});
  await page
    .getByRole("button", { name: "Enable history and save summary" })
    .click();
  await expect(page.getByText("Saved to history.")).toBeVisible();
  await page.getByRole("button", { name: "Reset", exact: true }).click();
  await expect(headers).toHaveValue("");
  await expect(page.getByRole("region", { name: "Result" })).toHaveCount(0);

  await page.goto("/tools/cookie-flag-inspector");
  await page
    .getByLabel("Set-Cookie headers")
    .fill(
      "Set-Cookie: private-cookie-name=private-cookie-value; Secure; HttpOnly; SameSite=Lax",
    );
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await page
    .getByRole("button", { name: "Save to history", exact: true })
    .click();
  const saved = await readWorkspace(page);
  expect(
    saved.history.map(
      (entry: { observation: { toolId: string } }) => entry.observation.toolId,
    ),
  ).toEqual(["S02", "S01"]);
  expect(JSON.stringify(saved)).not.toContain("private-");

  await page.goto("/tools/defensive-report-builder");
  await expect(page.getByRole("button", { name: "Print report" })).toHaveCount(
    0,
  );
  await page.getByLabel(/^Security Headers/).check();
  const notes = "<img src=x onerror=alert(1)>\n=2+2";
  await page.getByLabel("Notes (optional)").fill(notes);
  const preview = page.getByRole("region", {
    name: "NetScope Defensive Report",
  });
  await expect(preview).toContainText("User-provided response headers");
  await expect(preview).toContainText("HSTS requires a positive max-age");
  await expect(preview).not.toContainText("Cookie Flag Inspector");
  await expect(preview.locator("img")).toHaveCount(0);
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  expect(JSON.stringify(await readWorkspace(page))).not.toContain("onerror=");

  const markdownDownload = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download Markdown" }).click();
  const markdown = await readFile(
    (await (await markdownDownload).path())!,
    "utf8",
  );
  expect(markdown).toContain("- HSTS requires a positive max-age: Observed");
  expect(markdown).toContain("    <img src=x onerror=alert(1)>\n    =2+2");
  expect(markdown).not.toContain("Cookie Flag Inspector");
  const jsonDownload = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download JSON" }).click();
  const json = JSON.parse(
    await readFile((await (await jsonDownload).path())!, "utf8"),
  );
  expect(json).toMatchObject({
    notes,
    checks: [
      {
        toolId: "S01",
        checkedAt: saved.history[1].checkedAt,
        observations: expect.arrayContaining([
          { label: "HSTS requires a positive max-age", value: "Observed" },
        ]),
      },
    ],
  });
  expect(json.checks).toHaveLength(1);

  await page.screenshot({
    path: info.outputPath("report.png"),
    fullPage: true,
  });
  await page.emulateMedia({ media: "print" });
  await expect(preview).toBeVisible();
  await expect(page.getByRole("button", { name: "Print report" })).toBeHidden();
  await expect(page.getByLabel("Notes (optional)")).toBeHidden();
  await expect(
    page.getByRole("region", { name: "Related tools" }),
  ).toBeHidden();
  await page.emulateMedia({ media: "screen" });
  await page.reload();
  await expect(page.getByLabel(/^Security Headers/)).not.toBeChecked();
  await expect(page.getByLabel("Notes (optional)")).toHaveValue("");
  await page.goto("/workspace");
  await page.getByLabel("Allow saving summaries to local history").uncheck();
  await page
    .getByRole("button", { name: /^Remove Cookie Flag Inspector/ })
    .click();
  const dialog = page.getByRole("alertdialog", {
    name: "Remove saved summary",
  });
  await expect(dialog).toHaveAccessibleDescription(/Cookie Flag Inspector/);
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  expect((await readWorkspace(page)).history).toHaveLength(2);
  await page
    .getByRole("button", { name: /^Remove Cookie Flag Inspector/ })
    .click();
  await dialog.getByRole("button", { name: "Remove summary" }).click();
  expect((await readWorkspace(page)).history).toHaveLength(1);
  await page.getByRole("button", { name: "Clear saved history" }).click();
  await page
    .getByRole("alertdialog")
    .getByRole("button", { name: "Clear saved history" })
    .click();
  await page.reload();
  await expect(page.getByText("No summaries saved.")).toBeVisible();
  await expect(
    page.getByLabel("Allow saving summaries to local history"),
  ).not.toBeChecked();
  await page.setViewportSize({ width: 320, height: 850 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
});

test("works when browser storage is unavailable and excludes sensitive analysis from history", async ({
  page,
}) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, "localStorage", {
      get() {
        throw new DOMException("Storage blocked", "SecurityError");
      },
    });
  });
  await page.goto("/tools/pcap-analyzer");
  await page.getByLabel("Use the built-in sample").check();
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(
    page.getByRole("region", { name: "Packet timeline" }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: /save summary|save to history/i }),
  ).toHaveCount(0);
  await page.goto("/tools/security-headers");
  await page
    .getByLabel("Response headers")
    .fill("X-Content-Type-Options: nosniff");
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(
    page.getByText("This browser is blocking local history."),
  ).toBeVisible();
  await page.goto("/workspace");
  await expect(
    page.getByText(/This browser is blocking local storage/),
  ).toBeVisible();
  await page.goto("/favorites");
  await expect(
    page.getByRole("heading", { name: "Favorites unavailable" }),
  ).toBeVisible();
});
