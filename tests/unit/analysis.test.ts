import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import {
  inspectFile,
  inspectHex,
  inspectEntropy,
} from "@/lib/local/analysis/bytes";
import { inspectCapture } from "@/lib/local/analysis/capture";
import { inspectFrame } from "@/lib/local/analysis/packet";
import { inspectHar } from "@/lib/local/analysis/har";
import { inspectLog } from "@/lib/local/analysis/log";
import {
  extractStrings,
  runPipeline,
  testRegex,
} from "@/lib/local/analysis/text";
import { sampleCapture } from "@/lib/local/analysis/samples";
import { readCertificate } from "@/lib/local/certificates";
import {
  ipv4DnsFrame,
  ipv6TcpFrame,
  mixedCaptureFixture,
  mixedLog,
  packetNgFixture,
  protectedHar,
} from "../fixtures/analysis";

describe("bounded byte and certificate analysis", () => {
  it("uses the requested byte offset and shows both endian interpretations", () => {
    const result = inspectHex(Uint8Array.of(65, 1, 2, 255, 128, 0), 1);
    expect(result.tables?.[0]?.rows[0]).toEqual([
      "0x00000000",
      "41 01 02 FF 80 00",
      "A.....",
    ]);
    expect(result.tables?.[1]?.rows[1]).toEqual([
      "16",
      "258",
      "513",
      "258",
      "513",
    ]);
    expect(() => inspectHex(Uint8Array.of(1), 1)).toThrow(/offset/);
    expect(() => inspectHex(new Uint8Array(), 0)).toThrow(/nonempty/);
  });

  it("calculates known entropy and handles partial blocks", () => {
    const input = Uint8Array.from({ length: 260 }, (_, index) => index & 255);
    const result = inspectEntropy(input, 256);
    expect(result.tables?.[0]?.rows).toEqual([
      ["0x00000000", "256", "8.000"],
      ["0x00000100", "4", "2.000"],
    ]);
    expect(result.facts).toContainEqual(["Blocks measured", "2"]);
    expect(inspectEntropy(new Uint8Array(256), 256).facts).toContainEqual([
      "Overall entropy",
      "0.000 bits per byte",
    ]);
    expect(() => inspectEntropy(new Uint8Array(), 256)).toThrow(/nonempty/);
  });

  it("recognizes a file signature and hashes binary inputs including empty files", async () => {
    const signature = Uint8Array.of(137, 80, 78, 71, 13, 10, 26, 10);
    const result = await inspectFile(signature.buffer);
    expect(result.facts).toContainEqual(["Signature hint", "PNG image"]);
    expect(result.facts).toContainEqual([
      "SHA-256",
      createHash("sha256").update(signature).digest("hex"),
    ]);
    expect((await inspectFile(new ArrayBuffer(0))).facts).toContainEqual([
      "Size",
      "0 bytes",
    ]);
  });

  it("decodes the same certificate from PEM and DER and rejects appended data", async () => {
    const pem = await readFile(
      "tests/fixtures/security-certificate.pem",
      "utf8",
    );
    const raw = Uint8Array.from(
      Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ""), "base64"),
    );
    const details = await readCertificate(raw.buffer, 0, true);
    const original = await readCertificate(pem, 0, true);
    expect(details.fingerprint).toBe(original.fingerprint);
    expect(details.subject).toContain("CN=fixture.example");
    expect(details.extensions.length).toBeGreaterThan(0);
    expect(details.status).toBe("Not yet valid");
    const derWithNames = Uint8Array.from(
      await readFile("tests/fixtures/analysis-certificate.der"),
    );
    const named = await readCertificate(derWithNames.buffer, 0, true);
    expect(named.names.map(([, value]) => value)).toEqual([
      "analysis.example",
      "192.0.2.1",
    ]);
    expect(named.extensions.flat().join(" ")).toContain("digitalSignature");
    const extra = new Uint8Array(raw.length + 1);
    extra.set(raw);
    await expect(readCertificate(extra.buffer, 0, true)).rejects.toThrow(
      /one X.509/,
    );
  });
});

describe("packet and capture imports", () => {
  it("reads Ethernet VLAN, IPv4, UDP and compressed DNS answers", () => {
    const frame = inspectFrame(ipv4DnsFrame(), 1);
    expect(frame.tables?.map(({ title }) => title)).toEqual([
      "Ethernet",
      "IPv4",
      "UDP",
      "DNS",
    ]);
    expect(frame.tables?.[0]?.rows).toContainEqual(["VLAN ID", "3"]);
    expect(frame.tables?.at(-1)?.rows).toContainEqual([
      "Answer 1",
      "example.com A 192.0.2.5 (TTL 60 s)",
    ]);
    expect(frame.facts).toContainEqual(["Coverage", "Decoded"]);
  });

  it("bounds IPv6 extensions, reads TCP flags, and distinguishes incomplete frames", () => {
    const frame = ipv6TcpFrame();
    const decoded = inspectFrame(frame, 101);
    expect(decoded.tables?.map(({ title }) => title)).toEqual([
      "IPv6",
      "IPv6 extensions",
      "TCP",
    ]);
    expect(decoded.tables?.[0]?.rows).toContainEqual([
      "Destination",
      "2001:db8::2",
    ]);
    expect(decoded.tables?.[2]?.rows).toContainEqual(["Flags", "SYN"]);
    expect(inspectFrame(frame.subarray(0, 42), 101).facts).toContainEqual([
      "Coverage",
      "Truncated",
    ]);
    frame[6] = 50;
    expect(inspectFrame(frame, 101).warnings?.join(" ")).toContain(
      "Encrypted ESP",
    );
  });

  it("reads synthetic ICMP capture records and rejects truncated file records", () => {
    const capture = sampleCapture();
    const result = inspectCapture(capture, true);
    expect(result.facts).toContainEqual(["Packets", "2"]);
    expect(
      result.tables?.find(({ title }) => title === "Protocol distribution")
        ?.rows,
    ).toContainEqual(["ICMP", "2"]);
    expect(
      result.tables?.find(({ title }) => title === "Top conversations")?.rows,
    ).toHaveLength(1);
    expect(result.source?.name).toBe("Built-in synthetic capture");
    expect(() => inspectCapture(capture.subarray(0, -1))).toThrow(
      /truncated PCAP packet record/i,
    );
    expect(inspectCapture(capture.subarray(0, 24)).facts).toContainEqual([
      "Packets",
      "0",
    ]);
  });

  it.each([false, true])(
    "reads PCAPNG timestamps, simple packets, and section byte order (%s)",
    (little) => {
      const capture = packetNgFixture(little);
      const result = inspectCapture(capture);
      expect(result.facts).toContainEqual(["Format", "PCAPNG"]);
      expect(result.facts).toContainEqual(["Packets", "2"]);
      expect(result.facts).toContainEqual(["Packets with timestamp", "1"]);
      expect(result.facts).toContainEqual([
        "First timestamp (UTC)",
        "1970-01-01T00:00:03.500Z",
      ]);
      expect(result.warnings?.join(" ")).toContain(
        "Skipped 1 other PCAPNG block.",
      );
      capture[capture.length - 1] ^= 1;
      expect(() => inspectCapture(capture)).toThrow(/block lengths disagree/i);
    },
  );

  it("reports unsupported link types rather than guessing the frame layout", () => {
    const capture = sampleCapture();
    new DataView(capture.buffer).setUint32(20, 127, true);
    const result = inspectCapture(capture);
    expect(result.tables?.[0]?.rows).toContainEqual(["Unsupported", "2"]);
    expect(result.tables?.[1]?.rows).toContainEqual(["127 (unsupported)", "2"]);
    expect(() => inspectCapture(Uint8Array.of(1, 2, 3, 4))).toThrow(/header/);
  });

  it("combines inclusive time ranges, exact protocols, and bidirectional conversations", () => {
    const capture = mixedCaptureFixture();
    const complete = inspectCapture(capture);
    expect(complete.capture.packets).toBe(4);
    expect(complete.capture.protocols).toEqual(["ICMP", "UDP/53"]);
    const conversation = complete.capture.conversations[0];
    expect(
      inspectCapture(capture, false, { conversation }).capture.packets,
    ).toBe(2);
    const time = {
      captureStart: complete.capture.timeRange!.first,
      from: 1,
      to: 2,
    };
    expect(inspectCapture(capture, false, { time }).capture.packets).toBe(2);
    const result = inspectCapture(capture, false, {
      conversation,
      time,
      protocol: "ICMP",
    });
    expect(result.facts).toContainEqual(["Packets", "1"]);
    expect(
      result.tables?.find(({ title }) => title === "Protocol distribution")
        ?.rows,
    ).toEqual([["ICMP", "1"]]);
    expect(
      inspectCapture(capture, false, { conversation, protocol: "UDP/53" })
        .capture.packets,
    ).toBe(0);
  });

  it("excludes untimed PCAPNG records only when a time bound is set", () => {
    const capture = packetNgFixture();
    expect(
      inspectCapture(capture, false, { protocol: "UDP/53" }).capture.packets,
    ).toBe(2);
    const result = inspectCapture(capture, false, {
      protocol: "UDP/53",
      time: { captureStart: 3500, to: 0 },
    });
    expect(result.facts).toContainEqual(["Packets", "1"]);
    expect(result.facts).toContainEqual(["Packets with timestamp", "1"]);
  });

  it("enforces the capture record limit even when no records match", () => {
    const capture = new Uint8Array(24 + 16 * 100001);
    capture.set(sampleCapture().subarray(0, 24));
    expect(() =>
      inspectCapture(capture, false, {
        time: { captureStart: 0, from: 1 },
      }),
    ).toThrow(/at most 100,000 packet records/i);
  });

  it("reads a big-endian nanosecond PCAP without treating fractions as microseconds", () => {
    const frame = ipv4DnsFrame();
    const bytes = new Uint8Array(40 + frame.byteLength);
    const view = new DataView(bytes.buffer);
    view.setUint32(0, 0xa1b23c4d);
    view.setUint16(4, 2);
    view.setUint16(6, 4);
    view.setUint32(16, 65535);
    view.setUint32(20, 1);
    view.setUint32(24, 1);
    view.setUint32(28, 250000000);
    view.setUint32(32, frame.byteLength);
    view.setUint32(36, frame.byteLength);
    bytes.set(frame, 40);
    expect(inspectCapture(bytes).facts).toContainEqual([
      "First timestamp (UTC)",
      "1970-01-01T00:00:01.250Z",
    ]);
  });

  it("starts a new PCAPNG interface table when section byte order changes", () => {
    const first = packetNgFixture(true);
    const second = packetNgFixture(false);
    const bytes = new Uint8Array(first.length + second.length);
    bytes.set(first);
    bytes.set(second, first.length);
    const result = inspectCapture(bytes);
    expect(result.facts).toContainEqual(["Packets", "4"]);
    expect(result.facts).toContainEqual(["Packets with timestamp", "2"]);
  });
});

describe("local text, log, and HAR tools", () => {
  it("extracts ASCII strings and defanged indicators with byte offsets", () => {
    const text =
      "Open https://example.com/private?q=secret and 192.0.2.10 for docs";
    const bytes = Uint8Array.from([0, 1, ...new TextEncoder().encode(text), 0]);
    const result = extractStrings(bytes, 4);
    expect(result.tables?.[0]?.rows).toContainEqual([
      "URL origin",
      "hxxps://example[.]com",
      "0x00000007",
    ]);
    expect(
      result.tables?.[0]?.rows.some(
        ([type, value]) =>
          type === "IPv4 address" && value === "192[.]0[.]2[.]10",
      ),
    ).toBe(true);
    expect(JSON.stringify(result)).not.toMatch(/q=secret|private|https:\/\//);
  });

  it("ignores HAR credentials and payloads while reporting timing and size coverage", () => {
    const result = inspectHar(protectedHar);
    expect(result.facts).toContainEqual(["Recorded entries", "3"]);
    expect(result.facts).toContainEqual(["Skipped entries", "1"]);
    expect(result.facts).toContainEqual([
      "Reported response body bytes",
      "50 across 1 entries",
    ]);
    expect(result.tables?.[0]?.rows).toEqual([
      ["200", "1"],
      ["429", "1"],
    ]);
    expect(result.tables?.[2]?.rows[0]).toEqual([
      "1",
      "GET",
      "https://example.com",
      "200",
      "123.0",
      "50",
      "110",
    ]);
    expect(JSON.stringify(result)).not.toMatch(
      /secret-|private-path|private-fragment|\/hidden/,
    );
    expect(inspectHar('{"log":{"entries":[]}}').facts).toContainEqual([
      "Recorded entries",
      "0",
    ]);
    expect(() => inspectHar('{"log":{}}')).toThrow(/entries/);
    expect(() => inspectHar("")).toThrow(/valid HAR/);
  });

  it("filters log examples without changing coverage and masks common secrets", () => {
    const result = inspectLog(mixedLog, "Warning", "retry");
    expect(result.facts).toContainEqual(["Events read", "4"]);
    expect(result.facts).toContainEqual([
      "Structured or timestamped events",
      "3",
    ]);
    expect(result.facts).toContainEqual(["Filter matches", "2"]);
    expect(result.tables?.[2]?.rows[0]).toContain("2");
    expect(result.tables?.[3]?.rows).toHaveLength(2);
    expect(JSON.stringify(result)).not.toMatch(
      /secret-access|secret-json|secret-text/,
    );
    expect(inspectLog(mixedLog, "Error", "").tables?.[3]?.rows).toEqual([]);
    expect(() => inspectLog("", "All", "")).toThrow(/nonempty/);
  });

  it("captures named regex groups and advances over Unicode zero-width matches", () => {
    const result = testRegex("(?<word>\\w+)=([0-9]+)", "g", "yes=12 no=3");
    expect(result.tables?.[0]?.rows[0]).toEqual([
      "0",
      "6",
      "yes=12",
      "1 = yes\n2 = 12\nword = yes",
    ]);
    expect(
      testRegex("(?:)", "gu", "😀").tables?.[0]?.rows.map(([start]) => start),
    ).toEqual(["0", "2"]);
    expect(testRegex("x", "", "xx").tables?.[0]?.rows).toHaveLength(1);
    expect(() => testRegex("[", "g", "a")).toThrow(/invalid/);
  });

  it("applies pipeline steps in order and reports the step that fails", () => {
    const result = runPipeline("  NetScope  ", [
      "trim",
      "base64-encode",
      "base64-decode",
    ]);
    expect(result.text).toBe("NetScope");
    expect(result.tables?.[0]?.rows[1]).toContain("TmV0U2NvcGU=");
    expect(result.tables?.[0]?.rows[1]).toContain("Decode Base64");
    expect(() => runPipeline("?", ["trim", "base64-decode"])).toThrow(/Step 2/);
  });
});
