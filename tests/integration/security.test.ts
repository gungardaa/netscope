import { afterEach, describe, expect, it, vi } from "vitest";
import { POST as security } from "@/app/api/security/route";
import { POST as website } from "@/app/api/security/website/route";
import { observeContact, observeWebsite } from "@/lib/network/website";

const request = (data: unknown, headers: HeadersInit = {}) =>
  new Request("http://localhost/api/security", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(data),
  });
const cve = "CVE-2024-1234";
const publicAddress = { address: "93.184.216.34", family: 4 };
const signal = () => new AbortController().signal;
const contact = new URL("https://example.com/.well-known/security.txt");

afterEach(() => vi.unstubAllGlobals());

describe("security provider boundaries and evidence", () => {
  it("rejects extra fields, unauthorized browser origins, oversize requests, and ranges before egress", async () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    expect(
      (
        await security(
          request({ mode: "cve", cve }, { "sec-fetch-site": "cross-site" }),
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await security(
          request({ mode: "cve", cve, url: "https://example.com" }),
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await security(
          request({
            mode: "package",
            ecosystem: "npm",
            name: "example",
            version: "^1.0.0",
          }),
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await security(
          request({
            mode: "email",
            domain: "printer.local",
            resolver: "google",
          }),
        )
      ).status,
    ).toBe(400);
    expect(
      (await security(request({ mode: "cve", cve: "x".repeat(5000) }))).status,
    ).toBe(413);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("sends only exact OSV coordinates and scopes fix information to the selected package", async () => {
    const mock = vi.fn(async () =>
      Response.json({
        vulns: [
          {
            id: "TEST-1234",
            summary: "Fixture advisory",
            affected: [
              {
                package: { ecosystem: "npm", name: "example" },
                ranges: [
                  {
                    type: "SEMVER",
                    events: [{ introduced: "1.0.0" }, { fixed: "1.2.3" }],
                  },
                ],
              },
              {
                package: { ecosystem: "npm", name: "other" },
                ranges: [{ type: "SEMVER", events: [{ fixed: "9.8.7" }] }],
              },
            ],
          },
        ],
        next_page_token: "provider-test-marker",
      }),
    );
    vi.stubGlobal("fetch", mock);
    const response = await security(
      request({
        mode: "package",
        ecosystem: "npm",
        name: "example",
        version: "1.1.0",
      }),
    );
    expect(mock).toHaveBeenCalledWith(
      new URL("https://api.osv.dev/v1/query"),
      expect.objectContaining({
        method: "POST",
        redirect: "manual",
        body: JSON.stringify({
          package: { name: "example", ecosystem: "npm" },
          version: "1.1.0",
        }),
      }),
    );
    const result = await response.json();
    expect(result).toMatchObject({
      status: "partial",
      sources: [{ name: "OSV" }],
    });
    expect(JSON.stringify(result)).toContain("1.2.3");
    expect(JSON.stringify(result)).not.toMatch(/9\.8\.7|provider-test-marker/);
  });

  it("distinguishes empty results, provider redirects, rate limits, and timeouts", async () => {
    const mock = vi
      .fn()
      .mockResolvedValueOnce(Response.json({}))
      .mockResolvedValueOnce(
        new Response(null, {
          status: 302,
          headers: { Location: "https://example.com/" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(null, { status: 429, headers: { "Retry-After": "30" } }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 504 }));
    vi.stubGlobal("fetch", mock);
    const input = {
      mode: "package",
      ecosystem: "npm",
      name: "example",
      version: "1.1.0",
    };
    expect(await (await security(request(input))).json()).toMatchObject({
      status: "success",
      sources: [{ status: "empty" }],
    });
    expect((await security(request(input))).status).toBe(502);
    const limited = await security(request(input));
    expect(limited.status).toBe(429);
    expect(limited.headers.get("Retry-After")).toBe("30");
    expect((await security(request(input))).status).toBe(504);
    expect(mock).toHaveBeenCalledTimes(4);
  });

  it("queries selected DNS records and omits DKIM without a selector", async () => {
    const mock = vi.fn(async (url: URL) =>
      url.searchParams.get("name") === "_dmarc.example.com."
        ? new Response(null, { status: 504 })
        : Response.json({
            Status: 0,
            AD: true,
            Answer: [
              {
                name: "example.com.",
                type: 16,
                TTL: 300,
                data: '"v=spf1" " -all"',
              },
            ],
          }),
    );
    vi.stubGlobal("fetch", mock);
    const result = await (
      await security(
        request({ mode: "email", domain: "example.com", resolver: "google" }),
      )
    ).json();
    expect(mock).toHaveBeenCalledTimes(5);
    expect(
      mock.mock.calls.every(
        ([url]) =>
          url.hostname === "dns.google" && !url.href.includes("_domainkey"),
      ),
    ).toBe(true);
    expect(result).toMatchObject({
      status: "partial",
      sources: [{ name: "Google Public DNS" }],
    });
    expect(result.data.findings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ rule: "SPF", status: "Observed" }),
        expect.objectContaining({ rule: "DMARC", status: "Uncertain" }),
      ]),
    );
  });

  it("queries one selected DKIM label and distinguishes DNSSEC flags from DNS records", async () => {
    const mock = vi.fn(async (url: URL) =>
      Response.json({
        Status: 0,
        AD: true,
        Answer:
          url.searchParams.get("name") === "chosen._domainkey.example.com."
            ? [
                {
                  name: "chosen._domainkey.example.com.",
                  type: 16,
                  TTL: 300,
                  data: '"v=DKIM1; p=public-key-fixture"',
                },
              ]
            : [],
      }),
    );
    vi.stubGlobal("fetch", mock);
    const email = await (
      await security(
        request({
          mode: "email",
          domain: "example.com",
          resolver: "cloudflare",
          selector: "chosen",
        }),
      )
    ).json();
    expect(email.data.findings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          rule: "DKIM for selected label",
          status: "Observed",
        }),
      ]),
    );
    const dns = await (
      await security(
        request({ mode: "dns", domain: "example.com", resolver: "cloudflare" }),
      )
    ).json();
    expect(dns.data.findings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          rule: "Parent DS record",
          status: "Missing",
          evidence: expect.stringContaining("Resolver AD flag is set."),
        }),
      ]),
    );
    expect(mock).toHaveBeenCalledTimes(10);
  });

  it("returns a dated CVSS observation and canonical NVD reference", async () => {
    const mock = vi.fn(async () =>
      Response.json({
        vulnerabilities: [
          {
            cve: {
              id: cve,
              published: "2024-03-23T14:33:02.500",
              vulnStatus: "Analyzed",
              descriptions: [
                { lang: "en", value: "Synthetic advisory summary." },
              ],
              references: [
                { url: "https://example.com/patch", tags: ["Patch"] },
              ],
              metrics: {
                cvssMetricV31: [
                  {
                    source: "nvd@nist.gov",
                    type: "Primary",
                    cvssData: {
                      version: "3.1",
                      baseScore: 6.5,
                      baseSeverity: "MEDIUM",
                    },
                  },
                ],
              },
            },
          },
        ],
      }),
    );
    vi.stubGlobal("fetch", mock);
    const response = await security(request({ mode: "cve", cve }));
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      data: {
        facts: expect.arrayContaining([
          ["CVSS base score", "6.5 / 10 (CVSS 3.1, MEDIUM)"],
        ]),
        links: [{ url: "https://nvd.nist.gov/vuln/detail/" + cve }],
      },
      sources: [{ name: "NIST National Vulnerability Database" }],
    });
  });

  it("shows KEV and EPSS independently with bounded source attribution", async () => {
    const fetch = vi.fn(async (url: URL) =>
      url.hostname === "raw.githubusercontent.com"
        ? new Response(
            JSON.stringify({
              dateReleased: "2026-01-10T01:02:03.000Z",
              count: 1,
              vulnerabilities: [{ cveID: cve, dateAdded: "2026-01-09" }],
            }),
            { headers: { "Content-Type": "text/plain; charset=utf-8" } },
          )
        : Response.json({}, { status: 429 }),
    );
    vi.stubGlobal("fetch", fetch);
    const limited = await (
      await security(request({ mode: "priority", cve }))
    ).json();
    expect(limited).toMatchObject({
      status: "partial",
      sources: [{ status: "success" }, { status: "failed" }],
      data: {
        facts: expect.arrayContaining([
          ["KEV catalog status", "Listed"],
          ["EPSS probability", "Unavailable"],
        ]),
      },
    });
    fetch.mockImplementation(async () =>
      Response.json({
        status: "OK",
        data: [
          {
            cve,
            epss: "0.250000000",
            percentile: "0.980000000",
            date: "2026-01-10",
          },
        ],
      }),
    );
    const complete = await (
      await security(request({ mode: "priority", cve }))
    ).json();
    expect(complete.data.facts).toEqual(
      expect.arrayContaining([
        ["EPSS probability", "25.00%"],
        ["EPSS percentile", "98.00%"],
      ]),
    );
    expect(fetch).toHaveBeenCalledTimes(3);
  });
});

describe("gated website security observations", () => {
  it("keeps both direct routes unavailable without preview configuration", async () => {
    expect(
      (await website(request({ mode: "contact", target: "example.com" })))
        .status,
    ).toBe(503);
    expect(
      (
        await website(
          request({ mode: "redirects", target: "https://example.com/" }),
        )
      ).status,
    ).toBe(503);
  });

  it("requires exact permission for the well-known path, rejects mixed DNS, and pins the request", async () => {
    const io = {
      resolve: vi.fn(async () => [publicAddress]),
      contact: vi.fn(async () => ({ status: 302 })),
    };
    await expect(
      observeContact(contact, new Set(["https://example.com/"]), signal(), io),
    ).rejects.toMatchObject({ status: 403 });
    expect(io.resolve).not.toHaveBeenCalled();
    io.resolve.mockResolvedValueOnce([
      publicAddress,
      { address: "169.254.169.254", family: 4 },
    ]);
    await expect(
      observeContact(contact, new Set([contact.href]), signal(), io),
    ).rejects.toMatchObject({ status: 403 });
    expect(io.contact).not.toHaveBeenCalled();
    await expect(
      observeContact(contact, new Set([contact.href]), signal(), io),
    ).resolves.toEqual({ status: 302 });
    expect(io.contact).toHaveBeenCalledExactlyOnceWith(
      contact,
      publicAddress,
      expect.any(AbortSignal),
    );
  });

  it("shows only visited approved hops and stops at unapproved redirects", async () => {
    const start = "http://example.com/start";
    const secure = "https://example.com/start";
    const io = {
      resolve: vi.fn(async () => [publicAddress]),
      head: vi
        .fn()
        .mockResolvedValueOnce({ status: 301, location: secure })
        .mockResolvedValueOnce({
          status: 302,
          location: "https://example.com/secret?key=private",
        }),
    };
    const result = await observeWebsite(
      start,
      "redirects",
      new Set([start, secure]),
      signal(),
      io,
    );
    expect(result).toMatchObject({
      status: "partial",
      data: {
        attempts: [
          {
            hops: [
              { url: start, statusCode: 301 },
              { url: secure, statusCode: 302 },
            ],
          },
        ],
      },
    });
    expect(JSON.stringify(result)).not.toMatch(/secret|private/);
    expect(io.head).toHaveBeenCalledTimes(2);
  });
});
