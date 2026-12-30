import { EventEmitter } from "node:events";
import type { IncomingHttpHeaders } from "node:http";
import type { RequestOptions } from "node:https";
import { Readable } from "node:stream";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const transport = vi.hoisted(() => ({
  lookup: vi.fn(),
  requestHttp: vi.fn(),
  requestHttps: vi.fn(),
}));
vi.mock("node:dns/promises", () => ({ lookup: transport.lookup }));
vi.mock("node:http", () => ({ request: transport.requestHttp }));
vi.mock("node:https", () => ({ request: transport.requestHttps }));

const host = "example.com";
const first = "http://" + host + "/start";
const second = "https://" + host + "/finish";
const contact = "https://" + host + "/.well-known/security.txt";
const publicAddress = "93.184.216.34";

function respond(
  statusCode: number,
  headers: IncomingHttpHeaders,
  chunks: Buffer[] = [],
) {
  const response = Object.assign(Readable.from(chunks), {
    statusCode,
    headers,
  });
  return (
    _url: URL,
    _options: RequestOptions,
    accept: (body: typeof response) => void,
  ) => Object.assign(new EventEmitter(), { end: () => accept(response) });
}

function post(mode: "redirects" | "contact", target: string) {
  return new Request("https://example.com/api/security/website", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Sec-Fetch-Site": "same-origin",
    },
    body: JSON.stringify({ mode, target }),
  });
}

beforeEach(() => {
  vi.resetModules();
  vi.resetAllMocks();
  vi.stubEnv("VERCEL", "1");
  vi.stubEnv("NETSCOPE_ENABLE_NETWORK_TOOLS", "1");
  vi.stubEnv("NETSCOPE_ENABLE_WEBSITE_TOOLS", "1");
  vi.stubEnv("NETSCOPE_ENABLE_SECURITY_WEBSITE_TOOLS", "1");
  vi.stubEnv(
    "NETSCOPE_APPROVED_WEBSITE_URLS",
    [first, second, contact].join("\n"),
  );
  transport.lookup.mockResolvedValue([{ address: publicAddress, family: 4 }]);
});

afterEach(() => vi.unstubAllEnvs());

describe("Phase 7 website route with the pinned Node transport", () => {
  it("requires the Phase 7 flag even if Phase 6 website tools are enabled", async () => {
    vi.stubEnv("NETSCOPE_ENABLE_SECURITY_WEBSITE_TOOLS", "0");
    const { POST } = await import("@/app/api/security/website/route");
    expect((await POST(post("contact", host))).status).toBe(503);
    expect(transport.lookup).not.toHaveBeenCalled();
    expect(transport.requestHttps).not.toHaveBeenCalled();
  });

  it("performs HTTPS GET for the exact path with pinned DNS and TLS verification", async () => {
    transport.requestHttps.mockImplementationOnce(
      respond(
        200,
        {
          "content-type": 'text/plain; charset="utf-8"',
        },
        [
          Buffer.from("Contact: mailto:security@example.com"),
          Buffer.from("\nExpires: 2030-01-01T00:00:00Z\n"),
        ],
      ),
    );
    const { POST } = await import("@/app/api/security/website/route");
    const result = await POST(post("contact", host));
    expect(result.status).toBe(200);
    expect(await result.json()).toMatchObject({
      method: "server",
      status: "success",
      data: {
        facts: expect.arrayContaining([
          ["Contacts", "mailto:security@example.com"],
        ]),
      },
    });
    expect(transport.lookup).toHaveBeenCalledExactlyOnceWith(host, {
      all: true,
    });
    expect(transport.requestHttp).not.toHaveBeenCalled();
    expect(transport.requestHttps).toHaveBeenCalledExactlyOnceWith(
      new URL(contact),
      expect.objectContaining({
        method: "GET",
        family: 4,
        rejectUnauthorized: true,
        agent: false,
        maxHeaderSize: 8192,
        signal: expect.any(AbortSignal),
        headers: {
          Accept: "text/plain",
          "Cache-Control": "no-cache",
          "Accept-Encoding": "identity",
        },
      }),
      expect.any(Function),
    );
    const options: RequestOptions = transport.requestHttps.mock.calls[0][1];
    const resolved = vi.fn();
    options.lookup?.(host, { family: 4, all: false }, resolved);
    expect(resolved).toHaveBeenCalledExactlyOnceWith(null, publicAddress, 4);
  });

  it.each([
    {
      label: "advertised oversize",
      headers: { "content-length": "32769" },
      chunks: [],
    },
    {
      label: "streamed oversize",
      headers: {},
      chunks: [Buffer.alloc(32768), Buffer.alloc(1)],
    },
    { label: "invalid UTF-8", headers: {}, chunks: [Buffer.from([0xff])] },
    {
      label: "compressed content",
      headers: { "content-encoding": "gzip" },
      chunks: [],
    },
  ])("rejects $label security.txt content", async ({ headers, chunks }) => {
    transport.requestHttps.mockImplementationOnce(
      respond(200, { "content-type": "text/plain", ...headers }, chunks),
    );
    const { POST } = await import("@/app/api/security/website/route");
    const result = await POST(post("contact", host));
    expect(result.status).toBe(502);
    expect(await result.json()).toMatchObject({
      error: { code: "upstream_failure" },
    });
  });

  it("reports missing and malformed responses distinctly without reading a redirect target", async () => {
    transport.requestHttps
      .mockImplementationOnce(respond(404, {}))
      .mockImplementationOnce(
        respond(200, { "content-type": 'text/plain; charset="utf-8' }),
      )
      .mockImplementationOnce(respond(302, { location: second }));
    const { POST } = await import("@/app/api/security/website/route");
    for (const status of ["Missing", "Uncertain", "Uncertain"]) {
      const result = await POST(post("contact", host));
      expect(await result.json()).toMatchObject({
        status: "partial",
        data: { findings: [{ status }] },
      });
    }
    expect(transport.requestHttps.mock.calls.map(([url]) => url.href)).toEqual([
      contact,
      contact,
      contact,
    ]);
  });

  it("uses only HEAD, rechecks the approved HTTPS hop, and stops at the boundary", async () => {
    transport.requestHttp.mockImplementationOnce(
      respond(301, { location: second }),
    );
    transport.requestHttps.mockImplementationOnce(
      respond(302, { location: "https://elsewhere.example.com/other" }),
    );
    const { POST } = await import("@/app/api/security/website/route");
    const result = await POST(post("redirects", first));
    expect(await result.json()).toMatchObject({
      status: "partial",
      data: {
        table: {
          rows: [
            ["1", "HTTP", host, "/start", "301"],
            ["2", "HTTPS", host, "/finish", "302"],
          ],
        },
      },
    });
    expect(transport.lookup.mock.calls).toEqual([
      [host, { all: true }],
      [host, { all: true }],
    ]);
    for (const [request, url] of [
      [transport.requestHttp, first],
      [transport.requestHttps, second],
    ] as const) {
      expect(request).toHaveBeenCalledExactlyOnceWith(
        new URL(url),
        expect.objectContaining({ method: "HEAD" }),
        expect.any(Function),
      );
    }
  });
});
