import { describe, expect, it } from "vitest";
import {
  decodeJwt,
  generatePassword,
  guidePassword,
  hashBytes,
  inspectUuid,
} from "@/lib/local/crypto-tools";
import { transformEncoding, utf8 } from "@/lib/local/encoding";
import { formatJson } from "@/lib/local/json";
import { describeTime, timestampMs } from "@/lib/local/timestamps";
import { compareLines } from "@/lib/local/text-diff";

describe("local utilities", () => {
  it.each([
    [
      "SHA-256",
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    ],
    [
      "SHA-384",
      "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    ],
    [
      "SHA-512",
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    ],
  ])("matches the abc digest for %s", async (scheme, expected) => {
    expect(await hashBytes(utf8("abc"), scheme)).toBe(expected);
  });

  it("generates passwords that include every selected character group", () => {
    const password = generatePassword(16, [
      "lower",
      "upper",
      "digits",
      "symbols",
    ]);
    expect(password).toHaveLength(16);
    for (const pattern of [/[a-z]/, /[A-Z]/, /\d/, /[^a-z0-9]/i])
      expect(password).toMatch(pattern);
    expect(() => generatePassword(2, ["lower", "upper", "digits"])).toThrow(
      /at least one/,
    );
    expect(() => generatePassword(10, [])).toThrow(/choose/i);
    expect(guidePassword("123456").warnings).toHaveLength(3);
  });

  it("inspects UUID variant and version", () => {
    expect(inspectUuid("550E8400-E29B-41D4-A716-446655440000")).toMatchObject({
      variant: "RFC 9562",
      version: "4 · random",
    });
    expect(inspectUuid("ffffffff-ffff-ffff-ffff-ffffffffffff").variant).toBe(
      "Max UUID",
    );
    expect(() => inspectUuid("550e8400e29b41d4a716446655440000")).toThrow(
      /format/,
    );
  });

  it("decodes compact JWT claim dates and reports a missing signature", () => {
    const header = "eyJhbGciOiJub25lIn0";
    const payload = "eyJpYXQiOjAsIm5iZiI6MSwiZXhwIjoyfQ";
    expect(decodeJwt(header + "." + payload + ".")).toMatchObject({
      hasSignature: false,
      timestamps: [
        ["Issued at", "1970-01-01T00:00:00.000Z"],
        ["Not before", "1970-01-01T00:00:01.000Z"],
        ["Expires at", "1970-01-01T00:00:02.000Z"],
      ],
    });
    expect(decodeJwt(header + "." + payload + ".YQ").hasSignature).toBe(true);
    expect(() => decodeJwt("x.x.x.x.x")).toThrow(/encrypted/);
    expect(() => decodeJwt("eA." + payload + ".")).toThrow(/header/);
  });

  it.each([
    ["base64", "foobar", "Zm9vYmFy"],
    ["base64url", "ø", "w7g"],
    ["base32", "foo", "MZXW6==="],
    ["binary", "A", "01000001"],
    ["hex", "é", "c3a9"],
    ["ascii", "Hi", "72 105"],
    ["unicode", "😀", "U+1F600"],
    ["url", "a b", "a%20b"],
    ["rot13", "Hello!", "Uryyb!"],
    ["defang", "https://example.com", "hxxps://example[.]com"],
  ])("round trips %s against known output", (format, input, output) => {
    expect(transformEncoding(input, format, false)).toBe(output);
    expect(transformEncoding(output, format, true)).toBe(input);
  });
  it("rejects malformed encodings, preserves a BOM, and allows raw binary bytes", () => {
    for (const [format, input] of [
      ["hex", "a"],
      ["base64", "Zh=="],
      ["base32", "MZX======"],
      ["binary", "1"],
      ["url", "%ZZ"],
      ["unicode", "U+D800"],
    ]) {
      expect(() => transformEncoding(input, format, true)).toThrow();
    }
    expect(() => transformEncoding("/w==", "base64", true)).toThrow(/UTF-8/);
    expect(transformEncoding("/w==", "base64", true, true)).toBe("ff");
    expect(transformEncoding("ff", "base64", false, true)).toBe("/w==");
    expect(transformEncoding("77u/", "base64", true)).toBe("\uFEFF");
    expect(transformEncoding("&lt;&amp;", "html", true)).toBe("<&");
    expect(
      transformEncoding(transformEncoding("<&é", "html", false), "html", true),
    ).toBe("<&é");
    expect(transformEncoding("", "hex", true)).toBe("");
  });

  it("preserves large JSON numbers, repeated keys, and escapes", () => {
    const input =
      '{"value": 9007199254740993, "value": -0, "text": "\\u0041", "list": []}';
    expect(formatJson(input, true)).toBe(
      '{"value":9007199254740993,"value":-0,"text":"\\u0041","list":[]}',
    );
    expect(formatJson(input)).toContain('  "list": []');
    expect(() => formatJson('{"a":1,}')).toThrow(/Invalid JSON/);
  });

  it("reports line counts and distinguishes a final newline", () => {
    expect(compareLines("alpha\nbeta\n", "alpha\ngamma\n")).toEqual({
      added: 1,
      removed: 1,
      unchanged: 1,
      text: "  alpha\n- beta\n+ gamma",
    });
    expect(compareLines("line\n", "line").text).toContain(
      "No newline at end of text",
    );
    expect(compareLines("", "").added).toBe(0);
  });

  it("handles pre-epoch decimals, invalid dates, and DST transitions", () => {
    expect(timestampMs("-0.001", "seconds")).toBe(-1);
    expect(describeTime("-1", "ms", "UTC").seconds).toBe("-0.001");
    expect(
      describeTime("2024-03-10T01:30:00-05:00", "iso", "America/New_York")
        .local,
    ).toContain("01:30");
    expect(
      describeTime("2024-03-10T07:30:00Z", "iso", "America/New_York").local,
    ).toContain("03:30");
    expect(timestampMs("1970-01-01", "iso")).toBe(0);
    expect(() => timestampMs("2024-02-30", "iso")).toThrow(/valid calendar/);
    expect(() => describeTime("0", "ms", "Mars/Olympus")).toThrow(/time zone/);
  });
});
