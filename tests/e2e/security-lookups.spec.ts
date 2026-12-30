import { expect, test } from "@playwright/test";

test("keeps the dependency file local and discloses a provider rate limit", async ({
  page,
}) => {
  await page.goto("/tools/package-advisory-check");
  const bodies: unknown[] = [];
  let release = () => {};
  const hold = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route("**/api/security", async (route) => {
    bodies.push(route.request().postDataJSON());
    await hold;
    await route.fulfill({
      status: 429,
      json: {
        method: "provider",
        status: "failed",
        error: {
          code: "rate_limited",
          message: "The source is rate-limiting requests.",
          retryAfterSeconds: 15,
        },
      },
    });
  });
  await page.getByLabel("npm package-lock.json (optional)").setInputFiles({
    name: "package-lock.json",
    mimeType: "application/json",
    buffer: Buffer.from(
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "": {
            dependencies: { fixture: "^1.0.0" },
            name: "secret-lockfile-project",
          },
          "node_modules/fixture": { version: "1.2.3" },
        },
      }),
    ),
  });
  await expect(
    page.getByText("Choose a package from 1 supported direct dependencies."),
  ).toBeVisible();
  expect(bodies).toEqual([]);
  await page.getByLabel("Package from lockfile").selectOption("0");
  await page.getByRole("button", { name: "Run" }).click();
  await expect(
    page.getByRole("status").filter({ hasText: "Running…" }),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Cancel" })).toBeVisible();
  release();
  await expect(page.getByText("Try again in 15 seconds.")).toBeVisible();
  expect(bodies).toEqual([
    { mode: "package", ecosystem: "npm", name: "fixture", version: "1.2.3" },
  ]);
});

test("shows source attribution and partial DNS coverage on desktop and mobile", async ({
  page,
}, info) => {
  await page.setViewportSize({
    width: info.project.name === "mobile" ? 375 : 1440,
    height: 850,
  });
  await page.route("**/api/security", (route) =>
    route.fulfill({
      json: {
        method: "provider",
        status: "partial",
        freshness: "observed",
        sources: [
          { name: "Cloudflare 1.1.1.1", observedAt: "2026-01-01T00:00:00Z" },
        ],
        data: {
          findings: [
            {
              rule: "DNSKEY zone key",
              status: "Uncertain",
              evidence: "The upstream lookup timed out.",
              action:
                "Compare the resolver result with your expected signing keys.",
              limit: "One resolver reports this observation.",
            },
          ],
        },
      },
    }),
  );
  await page.goto("/tools/dns-security-hygiene");
  await page.getByLabel("Domain").fill("example.com");
  await page.getByRole("button", { name: "Run" }).click();
  await expect(
    page.getByRole("heading", { name: "Partial result" }),
  ).toBeVisible();
  await expect(
    page.getByText("The upstream lookup timed out.", { exact: false }),
  ).toBeVisible();
  await expect(
    page.getByText("Provider lookup · observed · Cloudflare 1.1.1.1", {
      exact: false,
    }),
  ).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBe(true);
  await page.screenshot({
    path: info.outputPath("dns-security.png"),
    fullPage: true,
  });
});

test("withholds unverified direct website tools from the production catalog", async ({
  request,
}) => {
  for (const slug of [
    "https-redirect-inspector",
    "security-contact-policy",
    "tls-connection-inspector",
    "defensive-report-builder",
  ]) {
    expect((await request.get("/tools/" + slug)).status()).toBe(404);
  }
  expect(
    (
      await request.post("/api/security/website", {
        data: { mode: "contact", target: "example.com" },
      })
    ).status(),
  ).toBe(503);
});

test("keeps the preview session on same-origin lookups and reports platform limits", async ({
  page,
  context,
  baseURL,
}) => {
  await context.addCookies([
    { name: "preview_session", value: "test", url: baseURL },
  ]);
  const cookies: (string | undefined)[] = [];
  await page.route("**/api/security", async (route) => {
    cookies.push((await route.request().headerValue("cookie")) ?? undefined);
    await route.fulfill({
      status: 429,
      contentType: "text/plain",
      headers: { "Retry-After": "12" },
      body: "Too many requests",
    });
  });
  await page.goto("/tools/cve-lookup");
  await page.getByLabel("CVE ID").fill("CVE-2024-1234");
  await page.getByRole("button", { name: "Run" }).click();
  await expect(
    page.getByText("NetScope is rate-limiting requests."),
  ).toBeVisible();
  await expect(page.getByText("Try again in 12 seconds.")).toBeVisible();
  expect(cookies).toEqual(["preview_session=test"]);
});
