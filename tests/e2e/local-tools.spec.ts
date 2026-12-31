import { expect, test, type Page } from "@playwright/test";
import {
  mixedCaptureFixture,
  mixedLog,
  packetNgFixture,
  protectedHar,
} from "../fixtures/analysis";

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
    // The header and the browser tab share this icon. Next.js adds a cache key to the favicon URL.
    const brandIcon =
      url.pathname === "/icon.svg" &&
      (!url.search || /^\?icon\.[a-z0-9]{1,13}\.svg$/.test(url.search)) &&
      ["image", "other"].includes(request.resourceType());
    const localAsset =
      brandIcon || (!url.search && url.pathname.startsWith("/_next/static/"));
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
  ).toBeVisible({ timeout: 15000 });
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
  await expect(page.getByText("PCAPNG", { exact: true })).toBeVisible({
    timeout: 15000,
  });
  await expect(
    page.getByRole("region", { name: "Protocol distribution" }),
  ).toContainText("UDP/53");
  await expect(
    page.getByRole("region", { name: "Packet timeline" }),
  ).toContainText("1970-01-01T00:00:03.500Z");
  const conversations = page.getByRole("region", { name: "Top conversations" });
  await expect(
    conversations.getByRole("columnheader", { name: "Packets", exact: true }),
  ).toHaveCSS("overflow-wrap", "normal");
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

test("filters a capture by protocol, conversation, and time without sending requests", async ({
  page,
}, info) => {
  if (info.project.name === "mobile")
    await page.setViewportSize({ width: 320, height: 850 });
  await page.goto("/tools/pcap-analyzer");
  const requests = monitorProcessingRequests(page);
  await page.getByLabel("PCAP or PCAPNG file").setInputFiles({
    name: "mixed-capture.pcap",
    mimeType: "application/octet-stream",
    buffer: Buffer.from(mixedCaptureFixture()),
  });
  await page.getByRole("button", { name: "Run", exact: true }).click();

  const filters = page.getByRole("region", { name: "Filter packets" });
  const status = filters.getByRole("status").filter({ hasText: "Showing" });
  const protocol = filters.getByLabel("Protocol", { exact: true });
  const conversation = filters.getByLabel("Conversation", { exact: true });
  const from = filters.getByLabel("From (seconds)");
  const to = filters.getByLabel("To (seconds)");
  const apply = filters.getByRole("button", { name: "Apply filters" });
  const clear = filters.getByRole("button", { name: "Clear filters" });
  const pair = "192.0.2.1 ↔ 198.51.100.2 (ICMP)";

  await expect(status).toHaveText("Showing 4 of 4 packets.");
  await protocol.selectOption("UDP/53");
  await apply.click();
  await expect(status).toHaveText("Showing 1 of 4 packets.");
  await expect(
    page.getByRole("region", { name: "Protocol distribution" }),
  ).toContainText("UDP/53");
  await expect(
    page.getByRole("region", { name: "Protocol distribution" }),
  ).not.toContainText("ICMP");

  await conversation.selectOption(pair);
  await apply.click();
  await expect(page.getByText("No packets match these filters.")).toBeVisible();
  await expect(status).toHaveText("Showing 0 of 4 packets.");
  await clear.click();
  await expect(status).toHaveText("Showing 4 of 4 packets.");
  await expect(protocol).toHaveValue("");

  await conversation.selectOption(pair);
  await apply.click();
  await expect(status).toHaveText("Showing 2 of 4 packets.");
  await from.fill("1");
  await to.fill("2");
  await apply.click();
  await expect(status).toHaveText("Showing 1 of 4 packets.");
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  await filters.screenshot({ path: info.outputPath("pcap-filters.png") });

  await to.fill("0.5");
  await apply.click();
  await expect(filters.getByRole("alert")).toContainText(
    "start time must be at or before the end time",
  );
  await expect(status).toHaveText("Showing 1 of 4 packets.");
  await clear.click();
  await expect(status).toHaveText("Showing 4 of 4 packets.");
  await expect(conversation).toHaveValue("");
  await expect(from).toHaveValue("");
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
  await expect(result).toContainText(
    "In document 1, line 3, privileged is true.",
  );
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

type LocalCase = {
  slug: string;
  field: string;
  valid: string;
  invalid: string;
  expected: string | RegExp;
  select?: readonly [label: string, value: string];
};

const remainingLocalCases: LocalCase[] = [
  {
    slug: "vlsm-calculator",
    field: "Subnet requirements",
    valid: "Office, 60\nLab, 24",
    invalid: "Office, -60",
    expected: "192.0.2.64/27",
  },
  {
    slug: "wildcard-mask-converter",
    field: "IPv4 mask or CIDR",
    valid: "255.255.255.224",
    invalid: "255.1.0.0",
    expected: "0.0.0.31",
  },
  {
    slug: "ip-format-converter",
    field: "IP address",
    valid: "2001:0DB8::0042",
    invalid: "2001::gg",
    expected: "2001:db8::42",
  },
  {
    slug: "cidr-aggregator",
    field: "CIDR blocks",
    valid: "192.0.2.0/26\n192.0.2.64/26",
    invalid: "192.0.2.0/33",
    expected: "192.0.2.0/25",
  },
  {
    slug: "ip-range-to-cidr",
    field: "Start address",
    valid: "192.0.2.5",
    invalid: "192.0.2.15",
    expected: "192.0.2.8/30",
  },
  {
    slug: "cidr-overlap-containment",
    field: "CIDR blocks",
    valid: "192.0.2.0/24\n192.0.2.64/26",
    invalid: "192.0.2.0/24",
    expected: /contains/i,
  },
  {
    slug: "ip-address-classification",
    field: "IP address",
    valid: "100.64.0.1",
    invalid: "100.64.0.256",
    expected: "Shared Address Space",
  },
  {
    slug: "mac-address-utility",
    field: "MAC address",
    valid: "0211.2233.4455",
    invalid: "0211.2233.445g",
    expected: "02:11:22:33:44:55",
  },
  {
    slug: "password-strength-guide",
    field: "Password",
    valid: "password123",
    invalid: "",
    expected: "This resembles a commonly used password.",
  },
  {
    slug: "encode-decode",
    field: "Input",
    valid: "aGVsbG8=",
    invalid: "$$",
    select: ["Operation", "decode"],
    expected: "hello",
  },
  {
    slug: "json-formatter-validator",
    field: "JSON",
    valid: '{"active":true}',
    invalid: '{"active":',
    expected: '"active": true',
  },
  {
    slug: "timestamp-converter",
    field: "Timestamp",
    valid: "1700000000",
    invalid: "not-a-time",
    expected: "2023-11-14T22:13:20.000Z",
  },
  {
    slug: "uuid-generator-inspector",
    field: "UUID to inspect",
    valid: "9e197431-cd35-4778-800c-3ec496519261",
    invalid: "not-a-uuid",
    select: ["Operation", "inspect"],
    expected: "RFC 9562",
  },
  {
    slug: "waf-cdn-indicators",
    field: "Response headers",
    valid: "CF-Ray: synthetic",
    invalid: "CF-Ray",
    expected: "Cloudflare header indicator",
  },
  {
    slug: "web-technology-indicators",
    field: "Response headers",
    valid: "Server: nginx",
    invalid: "Server",
    expected: "nginx header indicator",
  },
];

for (const {
  slug,
  field,
  valid,
  invalid,
  expected,
  select,
} of remainingLocalCases) {
  test(
    slug + " validates input and computes the expected local result",
    async ({ page }) => {
      await page.goto("/tools/" + slug);
      const requests = monitorProcessingRequests(page);
      const run = page.getByRole("button", { name: "Run", exact: true });
      const input = page.getByLabel(field, { exact: true });
      const error = page.locator("main [role='alert']");
      const result = page.getByRole("region", { name: "Result", exact: true });
      if (select)
        await page
          .getByLabel(select[0], { exact: true })
          .selectOption(select[1]);
      await input.fill(invalid);
      await run.click();
      await expect(error).toBeVisible();
      await expect(result).toHaveCount(0);
      await input.fill(valid);
      await run.click();
      await expect(error).toHaveCount(0);
      await expect(result).toContainText(expected);
      await expect(result).toContainText("Local calculation");
      expect(requests).toEqual([]);
      if (slug === "password-strength-guide") {
        await expect(
          result.getByRole("button", { name: "Copy result" }),
        ).toHaveCount(0);
        expect(
          await page.evaluate(() => JSON.stringify(localStorage)),
        ).not.toContain(valid);
      }
    },
  );
}
