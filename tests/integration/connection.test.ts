import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

beforeEach(() => vi.resetModules());
afterEach(() => vi.unstubAllEnvs());

describe("Vercel connection observations", () => {
  it("ignores caller-supplied forwarding headers outside the Vercel runtime", async () => {
    vi.stubEnv("VERCEL", "");
    const { GET } = await import("@/app/api/connection/route");
    const result = await GET(
      new Request("http://localhost/api/connection", {
        headers: { "X-Vercel-Forwarded-For": "8.8.8.8" },
      }),
    );
    expect(result.status).toBe(503);
    expect(result.headers.get("Cache-Control")).toContain("private, no-store");
  });

  it("returns one platform-observed address and rejects invalid or chained values", async () => {
    vi.stubEnv("VERCEL", "1");
    vi.stubEnv("NETSCOPE_ENABLE_NETWORK_TOOLS", "1");
    const { GET } = await import("@/app/api/connection/route");
    const headers = {
      "X-Vercel-Forwarded-For": "2600::1",
      "X-Forwarded-For": "1.1.1.1",
    };
    const result = await GET(
      new Request("https://example.com/api/connection", { headers }),
    );
    expect(await result.json()).toMatchObject({
      status: "success",
      data: { ip: "2600::1", family: "IPv6" },
    });
    expect(result.headers.get("Cache-Control")).toContain("no-store");
    for (const value of ["", "8.8.8.8, 1.1.1.1", "127.0.0.1", "fc00::1"]) {
      expect(
        (
          await GET(
            new Request("https://example.com/api/connection", {
              headers: { ...headers, "X-Vercel-Forwarded-For": value },
            }),
          )
        ).status,
      ).toBe(503);
    }
  });
});
