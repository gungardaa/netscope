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

test("serves tool-specific metadata to visitors and link previews", async ({
  page,
  request,
}) => {
  const path = "/tools/subnet-calculator";
  const title = "Subnet Calculator | NetScope";
  const canonical = `https://ardanareswara-netscope.vercel.app${path}`;
  await page.goto(path);
  await expect(page).toHaveTitle(title);
  await expect(page.locator('link[rel="canonical"]')).toHaveAttribute(
    "href",
    canonical,
  );
  await expect(page.locator('meta[name="description"]')).toHaveAttribute(
    "content",
    "Calculate an IPv4 or IPv6 network, address range, and mask.",
  );

  const response = await request.get(path, {
    headers: { "User-Agent": "Twitterbot" },
  });
  expect(response.ok()).toBe(true);
  const head = (await response.text()).split("</head>")[0];
  expect(head).toContain(`property="og:title" content="${title}"`);
  expect(head).toContain(`property="og:url" content="${canonical}"`);
  expect(head).toContain('property="og:description"');
  expect(head).toContain(`name="twitter:title" content="${title}"`);
});

test("serves security headers for pages and the health route", async ({
  request,
}) => {
  for (const path of ["/", "/tools/pcap-analyzer", "/api/health"]) {
    const response = await request.get(path);
    expect(response.status(), path).toBe(200);
    expect(response.headers(), path).toMatchObject({
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "strict-origin-when-cross-origin",
      "permissions-policy": "camera=(), microphone=(), geolocation=()",
    });
    const policy = response.headers()["content-security-policy"];
    expect(policy).toContain("frame-ancestors 'none'");
    expect(policy).toContain("connect-src 'self'");
    expect(policy).toContain("worker-src 'self'");
    expect(policy).toContain("object-src 'none'");
    expect(policy).not.toContain("unsafe-eval");
    expect(response.headers()["x-powered-by"]).toBeUndefined();
  }
});
