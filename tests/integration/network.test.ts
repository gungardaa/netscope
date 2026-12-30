import { afterEach, describe, expect, it, vi } from "vitest";
import { POST as dns } from "@/app/api/dns/route";
import { POST as rdap } from "@/app/api/rdap/route";
import {
  dnsInput,
  normalizeDomain,
  normalizePublicIp,
  reverseName,
} from "@/lib/network/input";
import { lookupDns } from "@/lib/network/dns";
import {
  domainBootstrap,
  domainRecord,
  dnsMissing,
  dnsNxDomain,
  exampleAnswer,
  ipBootstrap,
  providerResponse,
} from "../fixtures/network";

function request(path: string, body: unknown, headers: HeadersInit = {}) {
  return new Request("http://localhost" + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
}
const lookup = {
  mode: "lookup",
  name: "Example.COM.",
  type: "A",
  resolver: "google",
} as const;
afterEach(() => vi.unstubAllGlobals());

describe("DNS provider routes", () => {
  it("normalizes IDNA names and reverse DNS without interpreting URLs", () => {
    expect(normalizeDomain("BÜCHER.Example.")).toBe("xn--bcher-kva.example");
    expect(normalizeDomain("_dmarc.example.com")).toBe("_dmarc.example.com");
    for (const value of [
      "https://example.com",
      "example.com:443",
      "example.com/path",
      "user@example.com",
      "example..com",
      "127.1",
    ]) {
      expect(normalizeDomain(value)).toBeNull();
    }
    expect(reverseName("192.0.2.10")).toBe("10.2.0.192.in-addr.arpa");
    expect(reverseName("2001:db8::1")).toBe(
      "1." + "0.".repeat(23) + "8.b.d.0.1.0.0.2.ip6.arpa",
    );
  });

  it("sends only the normalized DNS name and allowlisted record type with no client subnet", async () => {
    const fetcher = vi.fn(async () =>
      providerResponse(exampleAnswer, 200, "application/dns-json"),
    );
    vi.stubGlobal("fetch", fetcher);
    const response = await dns(
      request("/api/dns", lookup, { Origin: "http://localhost" }),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toContain("no-store");
    expect(fetcher).toHaveBeenCalledWith(
      new URL(
        "https://dns.google/resolve?name=example.com.&type=1&edns_client_subnet=0.0.0.0%2F0",
      ),
      expect.objectContaining({
        redirect: "manual",
        cache: "no-store",
        headers: { Accept: "application/dns-json" },
      }),
    );
    expect(await response.json()).toMatchObject({
      status: "success",
      method: "provider",
      freshness: "observed",
      data: {
        observations: [
          {
            state: "answer",
            responseCode: "NOERROR",
            flags: { authenticated: true, checkingDisabled: false },
            records: [
              { name: "example.com.", type: 1, ttl: 300, value: "192.0.2.10" },
            ],
          },
        ],
      },
    });
  });

  it("caps overview work and preserves absent answers and individual failures", async () => {
    let active = 0;
    let peak = 0;
    const fetcher = vi.fn(async (url: URL) => {
      active++;
      peak = Math.max(peak, active);
      await new Promise((resolve) => setTimeout(resolve, 1));
      active--;
      return url.searchParams.get("type") === "16"
        ? new Response(null, { status: 429, headers: { "Retry-After": "60" } })
        : providerResponse(dnsMissing);
    });
    vi.stubGlobal("fetch", fetcher);
    const result = await dns(
      request("/api/dns", {
        mode: "overview",
        name: "example.com",
        resolver: "cloudflare",
      }),
    );
    expect(result.status).toBe(200);
    expect(fetcher).toHaveBeenCalledTimes(8);
    expect(peak).toBe(4);
    const payload = await result.json();
    expect(payload.status).toBe("partial");
    expect(
      payload.data.observations.map((row: { state: string }) => row.state),
    ).toEqual([
      "empty",
      "empty",
      "empty",
      "failed",
      "empty",
      "empty",
      "empty",
      "empty",
    ]);
    expect(payload.data.observations[3].error).toMatchObject({
      code: "rate_limited",
      retryAfterSeconds: 60,
    });
  });

  it("distinguishes NXDOMAIN, a truncated response, and SERVFAIL across resolvers", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: URL) =>
        providerResponse(
          url.hostname === "dns.google" ? { Status: 2 } : dnsNxDomain,
        ),
      ),
    );
    const response = await dns(
      request("/api/dns", {
        mode: "compare",
        name: "example.com",
        type: "AAAA",
      }),
    );
    expect(await response.json()).toMatchObject({
      status: "partial",
      data: {
        observations: [
          { state: "nxdomain" },
          { state: "failed", responseCode: "SERVFAIL" },
        ],
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => providerResponse({ ...exampleAnswer, TC: true })),
    );
    const truncated = await dns(request("/api/dns", lookup));
    expect(await truncated.json()).toMatchObject({
      status: "partial",
      data: { observations: [{ state: "truncated" }] },
    });
  });

  it("queries a PTR name and labels missing PTR records", async () => {
    const fetcher = vi.fn(async () => providerResponse(dnsMissing));
    vi.stubGlobal("fetch", fetcher);
    const response = await dns(
      request("/api/dns", {
        mode: "reverse",
        ip: "192.0.2.10",
        resolver: "cloudflare",
      }),
    );
    expect(fetcher).toHaveBeenCalledWith(
      new URL(
        "https://cloudflare-dns.com/dns-query?name=10.2.0.192.in-addr.arpa.&type=12",
      ),
      expect.any(Object),
    );
    expect(await response.json()).toMatchObject({
      status: "success",
      data: { observations: [{ state: "empty" }] },
    });
  });

  it("rejects oversized or cross-origin requests and arbitrary destinations before fetching", async () => {
    const fetcher = vi.fn();
    vi.stubGlobal("fetch", fetcher);
    for (const payload of [
      { ...lookup, name: "example.com/path" },
      { ...lookup, resolver: "https://example.org" },
      { ...lookup, type: "ANY" },
      { ...lookup, url: "https://example.org" },
    ]) {
      expect((await dns(request("/api/dns", payload))).status).toBe(400);
    }
    expect(
      (await dns(request("/api/dns", { ...lookup, name: "x".repeat(5000) })))
        .status,
    ).toBe(413);
    expect(
      (
        await dns(
          request("/api/dns", lookup, { "Sec-Fetch-Site": "cross-site" }),
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await dns(
          request("/api/dns", lookup, { Origin: "https://example.org" }),
        )
      ).status,
    ).toBe(403);
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("handles invalid, oversized, redirected and rate-limited upstream responses", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        providerResponse({
          Status: 0,
          Answer: [{ ...exampleAnswer.Answer[0], TTL: -1 }],
        }),
      ),
    );
    expect((await dns(request("/api/dns", lookup))).status).toBe(502);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => providerResponse({ text: "x".repeat(300000) })),
    );
    expect((await dns(request("/api/dns", lookup))).status).toBe(502);
    const redirect = vi.fn(async () =>
      Response.redirect("https://another.example/dns"),
    );
    vi.stubGlobal("fetch", redirect);
    expect((await dns(request("/api/dns", lookup))).status).toBe(502);
    expect(redirect).toHaveBeenCalledTimes(1);
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(null, { status: 429, headers: { "Retry-After": "45" } }),
      ),
    );
    const limited = await dns(request("/api/dns", lookup));
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBe("45");
  });

  it("reports timeout separately from an empty response", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: URL, init: RequestInit) => {
        init.signal?.throwIfAborted();
        return providerResponse(dnsMissing);
      }),
    );
    const response = await lookupDns(
      dnsInput.parse(lookup),
      AbortSignal.abort(),
    );
    expect(response).toMatchObject({
      status: 504,
      result: { status: "failed", error: { code: "timeout" } },
    });
  });
});

describe("RDAP provider route", () => {
  it("uses the authoritative bootstrap endpoint and drops contact data and raw links", async () => {
    const fetcher = vi.fn(async (url: URL) =>
      providerResponse(
        url.hostname === "data.iana.org" ? domainBootstrap : domainRecord,
      ),
    );
    vi.stubGlobal("fetch", fetcher);
    const response = await rdap(
      request("/api/rdap", { query: "ExAmPlE.COM." }),
    );
    expect(response.status).toBe(200);
    expect(fetcher.mock.calls.map(([url]) => url.href)).toEqual([
      "https://data.iana.org/rdap/dns.json",
      "https://rdap.verisign.com/com/v1/domain/example.com",
    ]);
    const result = await response.json();
    expect(result).toMatchObject({
      status: "success",
      data: {
        query: "example.com",
        record: {
          nameservers: ["A.IANA-SERVERS.NET"],
          events: [{ action: "registration", date: "1995-08-14T04:00:00Z" }],
        },
      },
    });
    expect(result.warnings[0]).toContain("redacted");
    expect(JSON.stringify(result)).not.toMatch(
      /contact@example|unreviewed.example/,
    );
  });

  it("distinguishes missing registrations, unsupported coverage, and provider limits", async () => {
    const fetcher = vi.fn(async (url: URL) =>
      url.hostname === "data.iana.org"
        ? providerResponse(domainBootstrap)
        : providerResponse({}, 404),
    );
    vi.stubGlobal("fetch", fetcher);
    const missing = await rdap(request("/api/rdap", { query: "missing.com" }));
    expect(missing.status).toBe(200);
    expect(await missing.json()).toMatchObject({
      data: { record: null },
      sources: [{ status: "empty" }, {}],
    });
    fetcher.mockClear();
    expect(
      (await rdap(request("/api/rdap", { query: "example.org" }))).status,
    ).toBe(503);
    expect(fetcher).toHaveBeenCalledTimes(1);
    fetcher.mockImplementation(async (url: URL) =>
      url.hostname === "data.iana.org"
        ? providerResponse(domainBootstrap)
        : providerResponse({}, 429),
    );
    expect(
      (await rdap(request("/api/rdap", { query: "example.com" }))).status,
    ).toBe(429);
  });

  it("selects the most specific allocation and accepts reviewed IPv4 and IPv6", async () => {
    const fetcher = vi.fn(async (url: URL) => {
      if (url.hostname === "data.iana.org") {
        return providerResponse(
          url.pathname.endsWith("ipv6.json")
            ? {
                ...ipBootstrap,
                services: ipBootstrap.services.map(([prefixes, urls]) => [
                  prefixes.filter((prefix) => prefix.includes(":")),
                  urls,
                ]),
              }
            : {
                ...ipBootstrap,
                services: ipBootstrap.services.map(([prefixes, urls]) => [
                  prefixes.filter((prefix) => prefix.includes(".")),
                  urls,
                ]),
              },
        );
      }
      return providerResponse(
        url.pathname.includes(":")
          ? {
              objectClassName: "ip network",
              startAddress: "2600::",
              endAddress: "2600::ffff:ffff:ffff:ffff",
            }
          : {
              objectClassName: "ip network",
              startAddress: "8.8.8.0",
              endAddress: "8.8.8.255",
            },
      );
    });
    vi.stubGlobal("fetch", fetcher);
    expect(
      (await rdap(request("/api/rdap", { query: "8.8.8.8" }))).status,
    ).toBe(200);
    expect(
      (await rdap(request("/api/rdap", { query: "2600::1" }))).status,
    ).toBe(200);
    expect(fetcher.mock.calls.map(([url]) => url.href)).toContain(
      "https://rdap.arin.net/registry/ip/2600::1",
    );
    fetcher.mockClear();
    expect(
      (await rdap(request("/api/rdap", { query: "8.8.4.4" }))).status,
    ).toBe(503);
    expect(fetcher).toHaveBeenCalledTimes(1);
    fetcher.mockClear();
    expect(
      (await rdap(request("/api/rdap", { query: "::ffff:10.0.0.1" }))).status,
    ).toBe(400);
    expect(fetcher).not.toHaveBeenCalled();
    expect(normalizePublicIp("::ffff:8.8.8.8")).toEqual({
      ip: "8.8.8.8",
      family: "IPv4",
    });
  });
});
