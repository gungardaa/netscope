import { afterEach, describe, expect, it, vi } from "vitest";
import { POST as diagnostics } from "@/app/api/diagnostics/route";
import { GET as health } from "@/app/api/health/route";
import { timeSummary } from "@/lib/network/diagnostics-types";
import {
  exampleAnswer,
  providerResponse,
  ipBootstrap,
} from "../fixtures/network";

const run = (body: unknown) =>
  diagnostics(
    new Request("http://localhost/api/diagnostics", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  );
afterEach(() => vi.unstubAllGlobals());

describe("network diagnostics routes", () => {
  it("uses independent A and AAAA queries and preserves an upstream failure", async () => {
    const fetcher = vi.fn(async (url: URL) =>
      url.searchParams.get("type") === "1"
        ? providerResponse(exampleAnswer)
        : providerResponse({ Status: 2 }),
    );
    vi.stubGlobal("fetch", fetcher);
    const response = await run({ mode: "host", query: "Example.COM." });
    expect(await response.json()).toMatchObject({
      status: "partial",
      data: {
        host: "example.com",
        observations: [
          { state: "answer", query: { type: "A" } },
          {
            state: "failed",
            responseCode: "SERVFAIL",
            query: { type: "AAAA" },
          },
        ],
      },
    });
    expect(fetcher).toHaveBeenCalledTimes(2);
  });

  it("combines PTR and ARIN allocation without contacting the queried IP", async () => {
    const fetcher = vi.fn(async (url: URL) => {
      if (url.hostname === "data.iana.org")
        return providerResponse({
          services: [[["8.0.0.0/8"], ipBootstrap.services[0][1]]],
        });
      if (url.hostname === "rdap.arin.net")
        return providerResponse({
          objectClassName: "ip network",
          startAddress: "8.8.8.0",
          endAddress: "8.8.8.255",
        });
      return providerResponse({
        Status: 0,
        Answer: [
          {
            name: "8.8.8.8.in-addr.arpa.",
            type: 12,
            TTL: 30,
            data: "dns.google.",
          },
        ],
      });
    });
    vi.stubGlobal("fetch", fetcher);
    const response = await run({ mode: "host", query: "8.8.8.8" });
    expect(await response.json()).toMatchObject({
      status: "success",
      data: {
        observations: [{ state: "answer", query: { type: "PTR" } }],
        registration: { status: "success" },
      },
    });
    expect(fetcher.mock.calls.map(([url]) => url.hostname).sort()).toEqual([
      "cloudflare-dns.com",
      "data.iana.org",
      "rdap.arin.net",
    ]);
  });

  it("records bounded timings and distinguishes DNS errors from HTTP errors", async () => {
    const fetcher = vi
      .fn()
      .mockResolvedValueOnce(providerResponse(exampleAnswer))
      .mockResolvedValueOnce(providerResponse({ Status: 2 }))
      .mockResolvedValueOnce(new Response(null, { status: 503 }));
    vi.stubGlobal("fetch", fetcher);
    const payload = await (
      await run({
        mode: "timing",
        name: "example.com",
        type: "A",
        resolver: "cloudflare",
      })
    ).json();
    expect(payload.status).toBe("partial");
    expect(
      payload.data.attempts.map(
        ({ observation }: { observation: { state: string } }) =>
          observation.state,
      ),
    ).toEqual(["answer", "failed", "failed"]);
    expect(payload.data.attempts[1].observation.error.message).toContain(
      "SERVFAIL",
    );
    expect(payload.data.attempts[2].observation.error.message).toContain(
      "HTTP 503",
    );
    expect(payload.data.attempts[0].elapsedMs).toBeGreaterThanOrEqual(0);
    expect(timeSummary([40, 10, 20, 30])).toEqual({
      minimum: 10,
      median: 25,
      maximum: 40,
    });
  });

  it("stops repeated queries after a rate limit and rejects arbitrary resolvers", async () => {
    const fetcher = vi.fn(
      async () =>
        new Response(null, { status: 429, headers: { "Retry-After": "5" } }),
    );
    vi.stubGlobal("fetch", fetcher);
    const response = await run({
      mode: "timing",
      name: "example.com",
      type: "A",
      resolver: "google",
    });
    expect(await response.json()).toMatchObject({
      status: "partial",
      data: {
        attempts: [
          {
            observation: {
              error: { code: "rate_limited", retryAfterSeconds: 5 },
            },
          },
        ],
      },
    });
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(
      (
        await run({
          mode: "timing",
          name: "example.com",
          type: "A",
          resolver: "https://example.com",
        })
      ).status,
    ).toBe(400);
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("does not cache health replies or contact a provider", async () => {
    const fetcher = vi.fn();
    vi.stubGlobal("fetch", fetcher);
    const response = health();
    expect(response.headers.get("Cache-Control")).toContain("no-store");
    expect(await response.json()).toEqual({
      service: "netscope",
      status: "ok",
    });
    expect(fetcher).not.toHaveBeenCalled();
  });
});
