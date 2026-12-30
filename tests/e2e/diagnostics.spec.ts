import { expect, test } from "@playwright/test";
import { windowsTrace } from "../fixtures/traceroute";

test("checks the same-origin health endpoint on request", async ({ page }) => {
  const calls: string[] = [];
  page.on("request", (request) => {
    if (new URL(request.url()).pathname.startsWith("/api/"))
      calls.push(new URL(request.url()).pathname);
  });
  await page.goto("/tools/connection-diagnostics");
  await expect(
    page.getByRole("heading", { name: "Connection Diagnostics" }),
  ).toBeVisible();
  expect(calls).toEqual([]);
  await page.getByRole("button", { name: "Check connection" }).click();
  await expect(
    page.getByText("NetScope replied with its health response."),
  ).toBeVisible();
  await expect(page.getByText("This browser to NetScope")).toBeVisible();
  expect(calls).toEqual(["/api/health"]);
  await page.route("**/api/health", (route) => route.abort());
  await page.getByRole("button", { name: "Check connection" }).click();
  await expect(
    page.getByText("The connection result is inconclusive.", { exact: false }),
  ).toBeVisible();
});

test("imports a local route report and labels unanswered hops", async ({
  page,
}, info) => {
  const calls: string[] = [];
  page.on("request", (request) => {
    if (new URL(request.url()).pathname.startsWith("/api/"))
      calls.push(request.url());
  });
  await page.goto("/");
  await page.getByRole("searchbox", { name: "Search tools" }).fill("tracert");
  await page.getByRole("link", { name: /Traceroute Visualizer/ }).click();
  await page.getByLabel("Traceroute text file").setInputFiles({
    name: "tracert.txt",
    mimeType: "text/plain",
    buffer: Buffer.from(windowsTrace),
  });
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(
    page.getByRole("list", { name: "Imported hop sequence" }),
  ).toBeVisible();
  await expect(
    page.getByText("Hop 1 · 192.168.1.1", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("No reply · No reply · No reply", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText(/Local traceroute file/)).toBeVisible();
  expect(calls).toEqual([]);
  const width = info.project.name === "mobile" ? 375 : 1440;
  await page.setViewportSize({ width, height: 850 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  await page.screenshot({
    path: info.outputPath("traceroute-" + width + ".png"),
    fullPage: true,
  });
});

test("labels DNS timing, the execution point, and partial measurements", async ({
  page,
}) => {
  const date = "2026-12-29T12:00:00.000Z";
  await page.route("**/api/diagnostics", (route) =>
    route.fulfill({
      json: {
        status: "partial",
        method: "provider",
        observedAt: date,
        data: {
          kind: "dns-timing",
          observationPoint: "NetScope server · local runtime",
          attempts: [
            {
              elapsedMs: 15,
              observation: {
                query: {
                  name: "example.com",
                  type: "A",
                  resolver: "cloudflare",
                },
                observedAt: date,
                flags: {},
                state: "answer",
                responseCode: "NOERROR",
                records: [
                  {
                    name: "example.com.",
                    type: 1,
                    ttl: 60,
                    value: "192.0.2.10",
                  },
                ],
              },
            },
            {
              elapsedMs: 100,
              observation: {
                query: {
                  name: "example.com",
                  type: "A",
                  resolver: "cloudflare",
                },
                observedAt: date,
                state: "failed",
                error: {
                  code: "timeout",
                  message: "The lookup did not finish in time.",
                },
              },
            },
          ],
        },
      },
    }),
  );
  await page.goto("/tools/dns-response-test");
  await page.getByLabel("DNS name").fill("example.com");
  await page.getByRole("button", { name: "Run test" }).click();
  await expect(
    page.getByRole("heading", { name: "Partial result" }),
  ).toBeVisible();
  await expect(page.getByText(/NetScope server · local runtime/)).toBeVisible();
  await expect(
    page.getByText("1 of 2 attempts", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("cell", { name: "The lookup did not finish in time." }),
  ).toBeVisible();
});
