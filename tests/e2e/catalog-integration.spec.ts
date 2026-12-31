import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";
import {
  recordTypes,
  type DnsObservation,
  type RecordType,
} from "../../src/lib/network/types";

const checkedAt = "2026-12-29T12:00:00.000Z";
const providerResult = {
  status: "success",
  method: "provider",
  observedAt: checkedAt,
};

function dnsObservation(
  type: RecordType,
  name: string,
  value?: string,
): DnsObservation {
  const query = { type, name, resolver: "cloudflare" as const };
  return {
    query,
    observedAt: checkedAt,
    state: value ? "answer" : "empty",
    responseCode: "NOERROR",
    flags: { authenticated: true },
    records: value
      ? [{ name: name + ".", type: recordTypes[type], value, ttl: 300 }]
      : [],
  };
}

test("every listed tool has a working direct route", async ({
  page,
  request,
}, info) => {
  test.skip(
    info.project.name !== "desktop",
    "The HTTP catalogue is shared by both viewports.",
  );
  await page.goto("/");
  const links = await page.locator("main a.tool-row").evaluateAll((rows) =>
    rows.map((row) => ({
      href: row.getAttribute("href")!,
      title: row.querySelector("strong")!.textContent!,
    })),
  );
  expect(links).toHaveLength(53);
  expect(new Set(links.map(({ href }) => href)).size).toBe(links.length);
  const sitemap = await request.get("/sitemap.xml");
  expect(sitemap.ok()).toBe(true);
  expect(sitemap.headers()["content-type"]).toContain("xml");
  const sitemapPaths = Array.from(
    (await sitemap.text()).matchAll(/<loc>([^<]+)<\/loc>/g),
    ([, url]) => new URL(url).pathname,
  );
  expect(
    sitemapPaths.filter((path) => path.startsWith("/tools/")).sort(),
  ).toEqual(links.map(({ href }) => href).sort());
  expect(await (await request.get("/robots.txt")).text()).toContain(
    "Sitemap: https://ardanareswara-netscope.vercel.app/sitemap.xml",
  );
  for (let offset = 0; offset < links.length; offset += 5) {
    await Promise.all(
      links.slice(offset, offset + 5).map(async ({ href, title }) => {
        const response = await request.get(href);
        expect(response.status(), href).toBe(200);
        expect(await response.text(), href).toContain("<h1>" + title + "</h1>");
      }),
    );
  }
});

test("opens related tools from the result workspace", async ({ page }) => {
  await page.goto("/tools/dns-lookup");
  const related = page.getByRole("region", { name: "Related tools" });
  await expect(
    related.getByRole("link", { name: /^Email Security Records/ }),
  ).toHaveAttribute("href", "/tools/email-security-records");
  await expect(related.getByRole("link", { name: /^DNS Lookup/ })).toHaveCount(
    0,
  );

  await page.goto("/tools/security-headers");
  await page
    .getByLabel("Response headers")
    .fill("Strict-Transport-Security: max-age=3600");
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page.getByRole("region", { name: "Result" })).toBeVisible();
  await expect(
    related.getByRole("link", { name: /^Cookie Flag Inspector/ }),
  ).toBeVisible();
  await related
    .getByRole("link", { name: /^Defensive Report Builder/ })
    .click();
  await expect(page).toHaveURL("/tools/defensive-report-builder");
  await expect(
    page.getByRole("heading", { name: "Defensive Report Builder", level: 1 }),
  ).toBeVisible();
});

const onlineCases = [
  {
    slug: "dns-lookup",
    route: "dns",
    label: "DNS name",
    input: "example.com",
    body: {
      mode: "lookup",
      name: "example.com",
      type: "A",
      resolver: "cloudflare",
    },
    data: { observations: [dnsObservation("A", "example.com", "192.0.2.10")] },
    expected: "192.0.2.10",
  },
  {
    slug: "domain-dns-overview",
    route: "dns",
    label: "DNS name",
    input: "example.com",
    body: { mode: "overview", name: "example.com", resolver: "cloudflare" },
    data: {
      observations: [
        dnsObservation("A", "example.com", "192.0.2.10"),
        ...(["AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "CAA"] as const).map(
          (type) => dnsObservation(type, "example.com"),
        ),
      ],
    },
    expected: "No CAA records were returned.",
  },
  {
    slug: "reverse-dns",
    route: "dns",
    label: "IP address",
    input: "192.0.2.10",
    body: { mode: "reverse", ip: "192.0.2.10", resolver: "cloudflare" },
    data: {
      observations: [
        dnsObservation("PTR", "10.2.0.192.in-addr.arpa", "host.example.com."),
      ],
    },
    expected: "host.example.com.",
  },
  {
    slug: "rdap-registration-lookup",
    route: "rdap",
    label: "Registered domain or public IP",
    input: "example.com",
    body: { query: "example.com" },
    data: {
      kind: "domain",
      query: "example.com",
      record: {
        fields: [{ label: "Domain name", value: "EXAMPLE.COM" }],
        events: [],
        statuses: ["client transfer prohibited"],
        nameservers: ["a.iana-servers.net"],
      },
    },
    expected: "a.iana-servers.net",
  },
  {
    slug: "host-information",
    route: "diagnostics",
    label: "DNS name or public IP",
    input: "example.com",
    body: { mode: "host", query: "example.com" },
    data: {
      host: "example.com",
      observations: [
        dnsObservation("A", "example.com", "192.0.2.10"),
        dnsObservation("AAAA", "example.com"),
      ],
    },
    expected: "No AAAA records were returned.",
  },
  {
    slug: "email-security-records",
    route: "security",
    label: "Domain",
    input: "example.com",
    body: {
      mode: "email",
      domain: "example.com",
      resolver: "cloudflare",
      selector: "",
    },
    data: {
      facts: [
        ["Subject", "example.com"],
        ["DKIM", "No selector supplied"],
      ],
      table: { headers: ["Check", "State"], rows: [["MX", "No record"]] },
    },
    expected: "No selector supplied",
  },
  {
    slug: "kev-epss-lookup",
    route: "security",
    label: "CVE ID",
    input: "CVE-2024-1234",
    body: { mode: "priority", cve: "CVE-2024-1234" },
    data: {
      facts: [
        ["CVE ID", "CVE-2024-1234"],
        ["KEV", "Not listed"],
        ["EPSS score", "2.50%"],
      ],
    },
    expected: "2.50%",
  },
];

for (const { slug, route, label, input, body, data, expected } of onlineCases) {
  test(
    slug + " sends the intended query and displays the result with metadata",
    async ({ page }) => {
      let requests = 0;
      await page.route("**/api/" + route, (request) => {
        requests++;
        expect(request.request().postDataJSON()).toEqual(body);
        return request.fulfill({ json: { ...providerResult, data } });
      });
      await page.goto("/tools/" + slug);
      const field = page.getByLabel(label, { exact: true });
      await field.fill(input);
      expect(requests).toBe(0);
      await page.getByRole("button", { name: /^(Run|Run lookup)$/ }).click();
      const result = page.getByRole("region", { name: "Result", exact: true });
      await expect(result).toContainText(expected);
      await expect(result).toContainText("Provider lookup");
      await expect(result).toContainText(checkedAt);
      if (slug === "dns-lookup") {
        const event = page.waitForEvent("download");
        await result.getByRole("button", { name: "Download JSON" }).click();
        const file = await event;
        expect(
          JSON.parse(await readFile((await file.path())!, "utf8")),
        ).toEqual({ ...providerResult, data });
      }
      await page.getByRole("button", { name: "Reset", exact: true }).click();
      await expect(field).toHaveValue("");
      await expect(result).toHaveCount(0);
      expect(requests).toBe(1);
    },
  );
}

test("preserves preview authentication and handles a malformed platform rate-limit response", async ({
  page,
  context,
  baseURL,
}) => {
  await context.addCookies([
    { name: "preview_session", value: "test", url: baseURL },
  ]);
  await page.route("**/api/health", async (route) => {
    expect(await route.request().headerValue("cookie")).toContain(
      "preview_session=test",
    );
    await route.fulfill({ json: { service: "netscope", status: "ok" } });
  });
  await page.goto("/tools/connection-diagnostics");
  await page.getByRole("button", { name: "Check connection" }).click();
  await expect(
    page.getByText("NetScope replied with its health response."),
  ).toBeVisible();
  await page.route("**/api/dns", (route) =>
    route.fulfill({
      status: 429,
      contentType: "application/json",
      body: "Temporarily rate limited",
      headers: { "Retry-After": "15" },
    }),
  );
  await page.goto("/tools/dns-lookup");
  await page.getByLabel("DNS name").fill("example.com");
  await page.getByRole("button", { name: "Run lookup" }).click();
  const result = page.getByRole("region", { name: "Result", exact: true });
  await expect(result).toContainText("The request limit was reached.");
  await expect(result).toContainText("Try again in 15 seconds.");
});

test("cancels a security lookup and immediately allows a new request", async ({
  page,
}) => {
  let calls = 0;
  let release = () => {};
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route("**/api/security", async (route) => {
    calls++;
    if (calls === 1) {
      await pending;
      await route.abort();
      return;
    }
    await route.fulfill({
      json: {
        ...providerResult,
        data: { facts: [["CVE ID", "CVE-2024-1234"]] },
      },
    });
  });
  await page.goto("/tools/cve-lookup");
  await page.getByLabel("CVE ID").fill("CVE-2024-1234");
  const run = page.getByRole("button", { name: "Run", exact: true });
  try {
    await run.click();
    await expect.poll(() => calls).toBe(1);
    await page.getByRole("button", { name: "Cancel" }).click();
    await expect(page.getByText("Lookup canceled.")).toBeVisible();
    await expect(run).toBeEnabled();
    await run.click();
    await expect(page.getByRole("region", { name: "Result" })).toContainText(
      "CVE-2024-1234",
    );
    await expect(page.getByText("Lookup canceled.")).toHaveCount(0);
  } finally {
    release();
  }
});
