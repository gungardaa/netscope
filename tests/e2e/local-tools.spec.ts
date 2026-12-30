import { expect, test, type Page } from "@playwright/test";

function monitorProcessingRequests(page: Page) {
  const unexpected: string[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.protocol === "data:" || url.protocol === "blob:") return;
    // Next.js loads the shell's navigation links in the background.
    const navigationPrefetch =
      ["/", "/about", "/privacy", "/feedback"].includes(url.pathname) &&
      url.searchParams.has("_rsc") &&
      [...url.searchParams].every(([key, value]) =>
        key === "_rsc"
          ? /^[\w-]+$/.test(value)
          : key === "category" &&
            url.pathname === "/" &&
            ["dns", "network", "ip", "utilities", "security"].includes(value),
      );
    const localAsset =
      !url.search &&
      (url.pathname === "/favicon.ico" ||
        url.pathname.startsWith("/_next/static/"));
    if (
      url.origin !== "http://127.0.0.1:3100" ||
      request.method() !== "GET" ||
      request.postData() !== null ||
      (!localAsset && !navigationPrefetch)
    ) {
      unexpected.push(request.method() + " " + request.url());
    }
  });
  return unexpected;
}

test("reviews HTTP policies and masks cookies without a network lookup", async ({
  page,
}, info) => {
  await page.setViewportSize({
    width: info.project.name === "mobile" ? 375 : 1440,
    height: 850,
  });
  await page.goto("/tools/security-headers");
  const requests = monitorProcessingRequests(page);
  await page
    .getByLabel("Response headers")
    .fill(
      "Strict-Transport-Security: max-age=31536000\nContent-Security-Policy: script-src *; frame-ancestors 'none'\nX-Content-Type-Options: nosniff",
    );
  await page.getByRole("button", { name: "Run" }).click();
  await expect(
    page.getByText("A positive max-age was supplied."),
  ).toBeVisible();
  await expect(
    page.getByText("A policy lists a wildcard", { exact: false }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Frame embedding restrictions" }),
  ).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBe(true);
  await page.screenshot({
    path: info.outputPath("security-headers.png"),
    fullPage: true,
  });
  expect(requests.splice(0)).toEqual([]);

  await page.goto("/tools/cookie-flag-inspector");
  requests.splice(0);
  await page
    .getByLabel("Set-Cookie headers")
    .fill(
      "Set-Cookie: __Host-synthetic=hidden-canary; HttpOnly; Path=/; SameSite=Lax",
    );
  await page.getByRole("button", { name: "Run" }).click();
  const result = page.getByRole("region", { name: "Result", exact: true });
  await expect(result).toContainText("Cookie prefix requirements are unmet");
  await expect(result).not.toContainText(/hidden-canary|__Host-synthetic/);
  await expect(page.getByRole("button", { name: "Copy result" })).toHaveCount(
    0,
  );
  expect(requests).toEqual([]);
});

test("imports certificate and exposure fixtures in the browser and refuses unsupported XML", async ({
  page,
}) => {
  await page.goto("/tools/certificate-expiry");
  const requests = monitorProcessingRequests(page);
  await page
    .getByLabel("Certificate file")
    .setInputFiles("tests/fixtures/security-certificate.pem");
  await page.getByRole("button", { name: "Run" }).click();
  await expect(
    page.getByText("SHA-256 fingerprint", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText(
      "Host identity, revocation, and chain trust remain unverified.",
      { exact: false },
    ),
  ).toBeVisible();
  expect(requests.splice(0)).toEqual([]);

  await page.goto("/tools/exposure-report-import");
  requests.splice(0);
  await page
    .getByLabel("Nmap XML report")
    .setInputFiles("tests/fixtures/security-exposure.xml");
  await page.getByRole("button", { name: "Run" }).click();
  await expect(
    page.getByRole("cell", { name: "443", exact: true }),
  ).toBeVisible();
  const result = page.getByRole("region", { name: "Result", exact: true });
  await expect(result).toContainText("Imported Nmap XML report");
  await expect(result).not.toContainText(
    /192\.0\.2\.10|private-banner|private-script-data/,
  );
  await page.getByLabel("Nmap XML report").setInputFiles([]);
  await page
    .getByLabel("Or paste Nmap XML")
    .fill('<!DOCTYPE nmaprun SYSTEM "https://example.com/metadata"><nmaprun/>');
  await page.getByRole("button", { name: "Run" }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText(
    "unsupported XML declaration",
  );
  expect(requests).toEqual([]);
});

test("keeps configuration and URL input local while reporting source lines and unusual hosts", async ({
  page,
}) => {
  await page.goto("/tools/configuration-review");
  const requests = monitorProcessingRequests(page);
  await page
    .getByLabel("JSON or YAML configuration")
    .fill(
      "services:\n  fixture:\n    privileged: true\n    environment: {SECRET: canary-value}",
    );
  await page.getByRole("button", { name: "Run" }).click();
  const result = page.getByRole("region", { name: "Result", exact: true });
  await expect(result).toContainText("Document 1, line 3");
  await expect(result).not.toContainText("canary-value");
  expect(requests.splice(0)).toEqual([]);

  await page.goto("/tools/url-safety-inspector");
  requests.splice(0);
  await page
    .getByLabel("URL or text")
    .fill("https://account:canary-value@bücher.example/private-path?q=token");
  await page.getByRole("button", { name: "Run" }).click();
  await expect(result).toContainText("xn--bcher-kva[.]example");
  await expect(result).not.toContainText(/canary-value|private-path|q=token/);
  expect(requests).toEqual([]);
});

test("finds subnet calculator and calculates an IPv6 boundary in the browser", async ({
  page,
}, info) => {
  await page.goto("/");
  await page
    .getByRole("searchbox", { name: "Search tools" })
    .fill("subnet calculator");
  await page.getByRole("link", { name: /Subnet Calculator/ }).click();
  await expect(
    page.getByRole("heading", { name: "Subnet Calculator" }),
  ).toBeVisible();
  const requests = monitorProcessingRequests(page);
  await page.getByLabel("IP address with CIDR prefix").fill("2001:db8::1/129");
  await page.getByRole("button", { name: "Run" }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText(
    "0 to 128",
  );
  await page.getByLabel("IP address with CIDR prefix").fill("2001:db8::3/127");
  await page.getByRole("button", { name: "Run" }).click();
  await expect(
    page.getByText("2001:db8::2/127", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText("2001:db8::3", { exact: true })).toBeVisible();
  const viewport = info.project.name === "mobile" ? 375 : 1440;
  await page.setViewportSize({ width: viewport, height: 850 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBe(true);
  await page.screenshot({
    path: info.outputPath("subnet-" + viewport + ".png"),
  });
  expect(requests).toEqual([]);
});

test("hashes a selected file and keeps JWT and passwords out of requests and storage", async ({
  page,
}) => {
  await page.goto("/tools/hash-generator");
  await page.getByLabel("File to hash").setInputFiles({
    name: "hello.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("abc"),
  });
  const requests = monitorProcessingRequests(page);
  await page.getByRole("button", { name: "Run" }).click();
  await expect(page.getByLabel("Output", { exact: true })).toHaveText(
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
  expect(requests.splice(0)).toEqual([]);

  await page.goto("/tools/jwt-decoder");
  requests.splice(0);
  await page
    .getByLabel("JWT", { exact: true })
    .fill("eyJhbGciOiJub25lIn0.eyJleHAiOjB9.");
  await page.getByRole("button", { name: "Run" }).click();
  await expect(page.getByText("Unverified", { exact: true })).toBeVisible();
  await expect(
    page.getByText("1970-01-01T00:00:00.000Z", { exact: true }),
  ).toBeVisible();
  expect(requests.splice(0)).toEqual([]);

  await page.goto("/tools/password-generator");
  requests.splice(0);
  await page.getByRole("button", { name: "Run" }).click();
  const output = page.getByLabel("Output", { exact: true });
  await expect(output).toHaveText(/^\S{24}$/);
  await expect(page.getByRole("button", { name: "Download JSON" })).toHaveCount(
    0,
  );
  const password = await output.innerText();
  expect(
    await page.evaluate(() =>
      JSON.stringify({ ...localStorage, ...sessionStorage }),
    ),
  ).not.toContain(password);
  expect(
    await page.evaluate(() =>
      JSON.stringify({ ...localStorage, ...sessionStorage }),
    ),
  ).not.toContain("eyJhbGciOiJub25lIn0");
  expect(requests).toEqual([]);
});

test("runs text diff in a worker and previews a local PNG QR code", async ({
  page,
}) => {
  await page.goto("/tools/text-diff");
  const requests = monitorProcessingRequests(page);
  await page.getByRole("button", { name: "Run" }).click();
  await expect(page.getByLabel("Output", { exact: true })).toContainText(
    "- beta",
  );
  await expect(page.getByLabel("Output", { exact: true })).toContainText(
    "+ gamma",
  );
  expect(requests.splice(0)).toEqual([]);
  await page.goto("/tools/qr-code-generator");
  requests.splice(0);
  await page.getByRole("button", { name: "Run" }).click();
  const preview = page.getByRole("img", { name: "Generated QR code" });
  await expect(preview).toHaveAttribute(
    "src",
    /^data:image\/png;base64,iVBORw0KGgo/,
  );
  await expect
    .poll(() =>
      preview.evaluate((node) => (node as HTMLImageElement).naturalWidth),
    )
    .toBeGreaterThan(0);
  const download = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download PNG" }).click();
  expect((await download).suggestedFilename()).toBe("netscope-qr.png");
  expect(requests).toEqual([]);
});
