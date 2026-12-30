import { describe, expect, it } from "vitest";
import { parseTrace, readTraceFile } from "@/lib/local/traceroute";
import { unixTrace, windowsTrace } from "../fixtures/traceroute";

describe("imported traceroute reports", () => {
  it("keeps implicit addresses, less-than timing, and unanswered probes in Windows output", () => {
    const trace = parseTrace(windowsTrace);
    expect(trace.format).toBe("Windows tracert");
    expect(trace.hops[0]).toMatchObject({
      number: 1,
      addresses: ["192.168.1.1"],
      families: ["IPv4"],
      probes: ["<1 ms", "2 ms", "*"],
    });
    expect(trace.hops[1]).toMatchObject({
      number: 2,
      addresses: [],
      probes: ["*", "*", "*"],
    });
    expect(trace.hops[2].addresses).toEqual(["192.0.2.10"]);
  });

  it("reads scoped and multiple IPv6 addresses on Unix", () => {
    const trace = parseTrace(unixTrace);
    expect(trace.format).toBe("Unix traceroute");
    expect(trace.hops[0].addresses).toEqual(["fe80::1%eth0"]);
    expect(trace.hops[1]).toMatchObject({
      addresses: ["2001:db8::1", "2001:db8::2"],
      families: ["IPv6"],
      probes: ["5.1 ms", "6.2 ms"],
    });
  });

  it("handles UTF-16 Windows exports and rejects invalid input", () => {
    const bytes = Uint8Array.from(
      Buffer.from("\uFEFF" + windowsTrace, "utf16le"),
    );
    expect(readTraceFile(bytes.buffer)).toBe(windowsTrace);
    expect(() => readTraceFile(Uint8Array.of(0xff).buffer)).toThrow(/UTF-8/);
    expect(() => parseTrace("invalid output")).toThrow(/No hop rows/);
    expect(() =>
      parseTrace(
        Array.from({ length: 129 }, (_, i) => i + 1 + " * * *").join("\n"),
      ),
    ).toThrow(/128 hop rows/);
  });
});
