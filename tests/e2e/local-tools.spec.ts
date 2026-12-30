import { expect, test, type Page } from "@playwright/test";
import { mixedLog, packetNgFixture, protectedHar } from "../fixtures/analysis";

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
            [
              "dns",
              "network",
              "ip",
              "utilities",
              "security",
              "analysis",
            ].includes(value),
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

test("imports PCAP and PCAPNG and displays the capture timeline without network processing", async ({
  page,
}, info) => {
  await page.setViewportSize({
    width: info.project.name === "mobile" ? 375 : 1440,
    height: 850,
  });
  await page.goto("/tools/pcap-analyzer");
  const requests = monitorProcessingRequests(page);
  await page.getByLabel("Use the built-in sample").check();
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(
    page.getByText("Built-in synthetic capture", { exact: false }),
  ).toBeVisible();
  await expect(
    page.getByRole("region", { name: "Top conversations" }),
  ).toContainText("ICMP");
  await expect(
    page.getByRole("region", { name: "Packet timeline" }),
  ).toBeVisible();
  await page.getByLabel("PCAP or PCAPNG file").setInputFiles({
    name: "synthetic.pcapng",
    mimeType: "application/octet-stream",
    buffer: Buffer.from(packetNgFixture()),
  });
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page.getByText("PCAPNG", { exact: true })).toBeVisible();
  await expect(
    page.getByRole("region", { name: "Protocol distribution" }),
  ).toContainText("UDP/53");
  await expect(
    page.getByRole("region", { name: "Packet timeline" }),
  ).toContainText("1970-01-01T00:00:03.500Z");
  const conversations = page.getByRole("region", { name: "Top conversations" });
  expect(
    await conversations.evaluate(
      (table) => table.scrollWidth <= table.clientWidth,
    ),
  ).toBe(true);
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  await page.screenshot({
    path: info.outputPath("pcap-analysis.png"),
    fullPage: true,
  });
  expect(requests).toEqual([]);
});

test("inspects frame headers, hex values, entropy, file signatures, and certificates in a worker", async ({
  page,
}) => {
  async function open(slug: string) {
    await page.goto("/tools/" + slug);
    return monitorProcessingRequests(page);
  }
  const run = () =>
    page.getByRole("button", { name: "Run", exact: true }).click();
  let requests = await open("packet-frame-decoder");
  await run();
  await expect(
    page.getByRole("region", { name: "IPv4", exact: true }),
  ).toContainText("192.0.2.1");
  await expect(
    page.getByRole("region", { name: "ICMP", exact: true }),
  ).toContainText("Identifier");
  expect(requests).toEqual([]);

  requests = await open("hex-viewer");
  await page.getByLabel("Hexadecimal bytes").fill("01 02 41 42");
  await run();
  await expect(
    page.getByRole("region", { name: "Integers at selected offset" }),
  ).toContainText("258");
  expect(requests).toEqual([]);

  requests = await open("entropy-inspector");
  await page.getByLabel("Text to measure").fill("AAAA");
  await run();
  await expect(
    page.getByText("0.000 bits per byte", { exact: true }),
  ).toBeVisible();
  expect(requests).toEqual([]);

  requests = await open("file-inspector");
  await page.getByLabel("File to inspect").setInputFiles({
    name: "fixture.bin",
    mimeType: "application/octet-stream",
    buffer: Buffer.from("89504e470d0a1a0a", "hex"),
  });
  await run();
  await expect(page.getByText("PNG image", { exact: true })).toBeVisible();
  await expect(page.getByText("SHA-256", { exact: true })).toBeVisible();
  expect(requests).toEqual([]);

  requests = await open("x509-certificate-decoder");
  await page
    .getByLabel("PEM or DER certificate file")
    .setInputFiles("tests/fixtures/analysis-certificate.der");
  await run();
  await expect(
    page.getByText("CN=analysis.example", { exact: true }).first(),
  ).toBeVisible();
  await expect(
    page.getByRole("region", { name: "Subject alternative names" }),
  ).toContainText("192.0.2.1");
  await expect(
    page.getByRole("region", { name: "Certificate extensions" }),
  ).toBeVisible();
  expect(requests).toEqual([]);
});

test("processes a 16 MiB binary locally and rejects a file beyond the limit", async ({
  page,
}, info) => {
  test.skip(
    info.project.name !== "desktop",
    "One run checks the shared file limit.",
  );
  await page.goto("/tools/file-inspector");
  const requests = monitorProcessingRequests(page);
  const file = page.getByLabel("File to inspect");
  const run = page.getByRole("button", { name: "Run", exact: true });
  const limit = 16 * 1024 * 1024;
  const select = (size: number) =>
    file.setInputFiles({
      name: "large-synthetic.bin",
      mimeType: "application/octet-stream",
      buffer: Buffer.alloc(size),
    });
  await select(limit);
  await run.click();
  await expect(page.getByText("16,777,216 bytes", { exact: true })).toBeVisible(
    { timeout: 15000 },
  );
  await select(limit + 1);
  await run.click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText(
    "Choose a file of 16 MiB or less.",
  );
  expect(requests).toEqual([]);
});

test("withholds secrets from HAR and log results and defangs extracted indicators", async ({
  page,
}) => {
  await page.goto("/tools/har-analyzer");
  const requests = monitorProcessingRequests(page);
  await page.getByLabel("HAR file").setInputFiles({
    name: "example.har",
    mimeType: "application/json",
    buffer: Buffer.from(protectedHar),
  });
  await page.getByRole("button", { name: "Run", exact: true }).click();
  const result = page.getByRole("region", { name: "Result", exact: true });
  await expect(result).toContainText("https://example.com");
  await expect(result).not.toContainText(
    /secret-|private-path|private-fragment/,
  );
  await expect(page.getByRole("button", { name: "Download JSON" })).toHaveCount(
    0,
  );
  expect(requests.splice(0)).toEqual([]);

  await page.goto("/tools/log-analyzer");
  requests.splice(0);
  await page.getByLabel("Log text").fill(mixedLog);
  await page.getByLabel("Example severity").selectOption("Warning");
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(
    page.getByRole("region", { name: "Filtered examples" }),
  ).toContainText("Retry connection password=[withheld]");
  await expect(result).not.toContainText(
    /secret-access|secret-json|secret-text/,
  );
  expect(requests.splice(0)).toEqual([]);

  await page.goto("/tools/string-ioc-extractor");
  requests.splice(0);
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(
    page.getByRole("region", { name: "Indicators", exact: true }),
  ).toContainText("hxxps://example[.]com");
  expect(requests).toEqual([]);
});

test("runs regex matches and a reversible data pipeline locally", async ({
  page,
}) => {
  await page.goto("/tools/regex-tester");
  const requests = monitorProcessingRequests(page);
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(
    page.getByRole("region", { name: "Matches and captures" }),
  ).toContainText("packets=12");
  expect(requests.splice(0)).toEqual([]);
  await page.goto("/tools/data-pipeline");
  requests.splice(0);
  await page
    .getByLabel("Step 1", { exact: true })
    .selectOption("base64-encode");
  await page
    .getByLabel("Step 2", { exact: true })
    .selectOption("base64-decode");
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(
    page.getByRole("region", { name: "Transform steps" }),
  ).toContainText("TmV0U2NvcGU=");
  await expect(page.getByLabel("Output", { exact: true })).toHaveText(
    "NetScope",
  );
  expect(requests).toEqual([]);
});

test("cancels and times out a stalled analysis worker", async ({ page }) => {
  await page.addInitScript(() => {
    window.Worker = class extends Worker {
      postMessage() {}
    };
  });
  await page.goto("/tools/regex-tester");
  const run = page.getByRole("button", { name: "Run", exact: true });
  await run.click();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByText("Canceled.", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Test text")).toHaveValue(
    "packets=12 dropped=2",
  );
  await expect(run).toBeEnabled();
  await run.click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText(
    "The regex test timed out.",
  );
  await expect(run).toBeEnabled();
});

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
