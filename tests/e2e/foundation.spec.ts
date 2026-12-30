import { expect, test } from "@playwright/test";

test("renders the local directory at the configured viewport", async ({
  page,
}) => {
  await page.goto("/");

  await expect(page).toHaveTitle("NetScope");
  await expect(
    page.getByRole("heading", { level: 1, name: "Tools" }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", { name: /Subnet Calculator/ }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", { name: "NetScope", exact: true }),
  ).toHaveAttribute("href", "/");
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBe(true);
});

test("follows the system color scheme", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/");
  await expect(page.locator("body")).toHaveCSS(
    "background-color",
    "rgb(255, 255, 255)",
  );
  await page.emulateMedia({ colorScheme: "dark" });
  await expect(page.locator("body")).toHaveCSS(
    "background-color",
    "rgb(10, 10, 10)",
  );
});

test("an unpublished tool route returns 404", async ({ request }) => {
  const response = await request.get("/tools/does-not-exist");
  expect(response.status()).toBe(404);
});
