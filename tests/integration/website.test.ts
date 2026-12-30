import { describe, expect, it, vi } from "vitest";
import { observeWebsite } from "@/lib/network/website";
import { canonicalWebsiteUrl } from "@/lib/network/website-targets";
import { POST as website } from "@/app/api/website/route";

const target = "https://example.com/health";
const redirect = "https://example.com/status";
const approved = new Set([target, redirect]);
const signal = () => new AbortController().signal;
const publicAddress = { address: "93.184.216.34", family: 4 };

describe("controlled website observations", () => {
  it("keeps unconfigured HTTP observations unavailable", async () => {
    const response = await website(
      new Request("http://localhost/api/website", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: "status", url: target }),
      }),
    );
    expect(response.status).toBe(503);
  });
  it.each([
    "http://localhost/status",
    "https://127.0.0.1/",
    "https://[::ffff:127.0.0.1]/",
    "https://example.com:444/",
    "https://person@example.com/",
    "https://example.com/?private=x",
    "http://2130706433/",
    "https://example.com/#fragment",
  ])("rejects unsupported or unsafe target %s", (url) =>
    expect(canonicalWebsiteUrl(url)).toBeNull(),
  );
  it("checks the exact approved URL before resolving DNS", async () => {
    const io = { resolve: vi.fn(), head: vi.fn() };
    await expect(
      observeWebsite(
        "https://example.com/other",
        "status",
        approved,
        signal(),
        io,
      ),
    ).rejects.toMatchObject({ status: 403 });
    expect(io.resolve).not.toHaveBeenCalled();
  });
  it.each(["169.254.169.254", "::ffff:10.0.0.1", "fc00::1", "64:ff9b::a00:1"])(
    "rejects mixed public and nonpublic DNS answers containing %s",
    async (address) => {
      const io = {
        resolve: vi.fn(async () => [publicAddress, { address, family: 6 }]),
        head: vi.fn(),
      };
      const result = await observeWebsite(
        target,
        "status",
        approved,
        signal(),
        io,
      );
      expect(result).toMatchObject({
        status: "partial",
        data: { attempts: [{ error: { code: "not_permitted" } }] },
      });
      expect(io.head).not.toHaveBeenCalled();
    },
  );
  it("resolves each approved redirect and pins each request to its public address", async () => {
    const nextAddress = { address: "1.1.1.1", family: 4 };
    const io = {
      resolve: vi
        .fn()
        .mockResolvedValueOnce([publicAddress])
        .mockResolvedValueOnce([nextAddress]),
      head: vi
        .fn()
        .mockResolvedValueOnce({ status: 302, location: "/status" })
        .mockResolvedValueOnce({ status: 404 }),
    };
    const result = await observeWebsite(
      target,
      "status",
      approved,
      signal(),
      io,
    );
    expect(io.head).toHaveBeenNthCalledWith(
      1,
      new URL(target),
      publicAddress,
      expect.any(AbortSignal),
    );
    expect(io.head).toHaveBeenNthCalledWith(
      2,
      new URL(redirect),
      nextAddress,
      expect.any(AbortSignal),
    );
    expect(result).toMatchObject({
      status: "success",
      data: { attempts: [{ url: redirect, statusCode: 404, redirects: 1 }] },
    });
  });
  it.each([
    "https://other.example.com/health",
    "http://example.com/health",
    "/different",
    "https://127.0.0.1/metadata",
  ])(
    "stops a redirect outside its allowed boundary to %s",
    async (location) => {
      const io = {
        resolve: vi.fn(async () => [publicAddress]),
        head: vi.fn(async () => ({ status: 302, location })),
      };
      const result = await observeWebsite(
        target,
        "status",
        new Set([...approved, "http://example.com/health"]),
        signal(),
        io,
      );
      expect(result).toMatchObject({
        status: "partial",
        data: { attempts: [{ statusCode: 302, redirects: 0 }] },
      });
      expect(io.resolve).toHaveBeenCalledTimes(1);
    },
  );
  it("caps redirect loops and records HTTP statuses during three latency attempts", async () => {
    const io = {
      resolve: vi.fn(async () => [publicAddress]),
      head: vi.fn(async () => ({ status: 302, location: "/health" })),
    };
    expect(
      await observeWebsite(target, "status", approved, signal(), io),
    ).toMatchObject({
      status: "partial",
      data: {
        attempts: [{ redirects: 0, note: "A redirect loop was detected." }],
      },
    });
    expect(io.head).toHaveBeenCalledTimes(1);
    const head = vi
      .fn()
      .mockResolvedValueOnce({ status: 204 })
      .mockResolvedValueOnce({ status: 302, location: "/status" })
      .mockResolvedValueOnce({ status: 503 });
    const result = await observeWebsite(target, "latency", approved, signal(), {
      ...io,
      head,
    });
    expect(head).toHaveBeenCalledTimes(3);
    expect(result).toMatchObject({
      status: "success",
      data: {
        attempts: [
          { statusCode: 204 },
          { statusCode: 302 },
          { statusCode: 503 },
        ],
      },
    });
  });
  it("labels timeouts and stops after a rate-limit response", async () => {
    const controller = new AbortController();
    const io = {
      resolve: vi.fn(async () => [publicAddress]),
      head: vi.fn(async () => {
        controller.abort();
        throw controller.signal.reason;
      }),
    };
    expect(
      await observeWebsite(target, "latency", approved, controller.signal, io),
    ).toMatchObject({
      status: "partial",
      data: { attempts: [{ error: { code: "timeout" } }] },
    });
    const head = vi.fn(async () => ({ status: 429 }));
    expect(
      await observeWebsite(target, "latency", approved, signal(), {
        ...io,
        head,
      }),
    ).toMatchObject({
      status: "partial",
      data: { attempts: [{ statusCode: 429 }] },
    });
    expect(head).toHaveBeenCalledTimes(1);
  });
});
