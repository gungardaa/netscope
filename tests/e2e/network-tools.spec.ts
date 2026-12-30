import { expect, test } from "@playwright/test";

test("compares public DNS results and distinguishes a partial lookup", async ({
  page,
}, info) => {
  let lookups = 0;
  await page.route("**/api/dns", async (route) => {
    lookups++;
    expect(route.request().postDataJSON()).toEqual({
      mode: "compare",
      name: "example.com",
      type: "A",
    });
    const observedAt = "2026-12-29T12:00:00.000Z";
    await route.fulfill({
      json: {
        status: "partial",
        method: "provider",
        freshness: "observed",
        observedAt,
        data: {
          observations: [
            {
              query: { name: "example.com", type: "A", resolver: "cloudflare" },
              observedAt,
              state: "answer",
              responseCode: "NOERROR",
              flags: { authenticated: true, checkingDisabled: false },
              records: [
                {
                  name: "example.com.",
                  type: 1,
                  ttl: 300,
                  value: "192.0.2.10",
                },
              ],
            },
            {
              query: { name: "example.com", type: "A", resolver: "google" },
              observedAt,
              state: "failed",
              error: {
                code: "timeout",
                message: "The lookup did not finish in time.",
              },
            },
          ],
        },
      },
    });
  });
  await page.goto("/");
  await page
    .getByRole("searchbox", { name: "Search tools" })
    .fill("resolver comparison");
  await page.getByRole("link", { name: /DNS Resolver Comparison/ }).click();
  await expect(
    page.getByRole("heading", { name: "DNS Resolver Comparison" }),
  ).toBeVisible();
  expect(lookups).toBe(0);
  await page.getByLabel("DNS name").fill("example.com");
  await page.getByRole("button", { name: "Run lookup" }).click();
  await expect(
    page.getByRole("heading", { name: "Partial result" }),
  ).toBeVisible();
  await expect(
    page.getByRole("cell", { name: "192.0.2.10", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("cell", { name: "300", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("The lookup did not finish in time.", { exact: true }),
  ).toBeVisible();
  expect(lookups).toBe(1);
  const width = info.project.name === "mobile" ? 375 : 1440;
  await page.setViewportSize({ width, height: 850 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  await page.screenshot({
    path: info.outputPath("dns-comparison-" + width + ".png"),
  });
});

test("shows a provider rate limit and keeps local calculations usable", async ({
  page,
}) => {
  await page.route("**/api/rdap", (route) =>
    route.fulfill({
      status: 429,
      json: {
        status: "failed",
        method: "provider",
        error: {
          code: "rate_limited",
          message: "The source is rate-limiting requests.",
          retryAfterSeconds: 30,
        },
      },
    }),
  );
  await page.goto("/tools/rdap-registration-lookup");
  await page.getByLabel("Registered domain or public IP").fill("example.com");
  await page.getByRole("button", { name: "Run lookup" }).click();
  await expect(page.getByText("Try again in 30 seconds.")).toBeVisible();
  await page.goto("/tools/subnet-calculator");
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page.getByText("192.0.2.0/27", { exact: true })).toBeVisible();
});
