import { describe, expect, it } from "vitest";
import {
  aggregateBlocks,
  coverRange,
  formatAddress,
  formatBlock,
  formatMac,
  parseAddress,
  parseBlock,
  planVlsm,
  relateBlocks,
  subnet,
  wildcardMask,
} from "@/lib/local/ip";
import { classifyIp } from "@/lib/local/ip-classification";

describe("IP calculations", () => {
  it.each([
    ["192.0.2.130/26", "192.0.2.128/26", "192.0.2.191", "64", "62"],
    ["192.0.2.3/31", "192.0.2.2/31", "192.0.2.3", "2", "2"],
    ["192.0.2.3/32", "192.0.2.3/32", "192.0.2.3", "1", "1"],
    [
      "2001:db8::2/64",
      "2001:db8::/64",
      "2001:db8::ffff:ffff:ffff:ffff",
      "18446744073709551616",
      undefined,
    ],
    ["2001:db8::3/127", "2001:db8::2/127", "2001:db8::3", "2", undefined],
    ["2001:db8::4/128", "2001:db8::4/128", "2001:db8::4", "1", undefined],
  ])(
    "calculates reference subnet %s",
    (input, network, last, addresses, usable) => {
      const result = subnet(parseBlock(input));
      expect(result).toMatchObject({ network, last, addresses });
      expect(result.usable).toBe(usable);
    },
  );

  it("allows the full address space without overflowing", () => {
    expect(subnet(parseBlock("255.255.255.255/0")).addresses).toBe(
      "4294967296",
    );
    expect(subnet(parseBlock("::/0")).addresses).toBe(
      "340282366920938463463374607431768211456",
    );
    expect(
      coverRange(
        parseAddress("::"),
        parseAddress("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
      ).map(formatBlock),
    ).toEqual(["::/0"]);
  });

  it.each([
    "127.1",
    "192.168.000.1",
    "1.2.3.256",
    "2001:db8::1::2",
    "1:2:3:4:5:6:7::8",
    "fe80::1%en0",
    "::ffff:192.0.2.256",
  ])("rejects ambiguous or malformed IP %s", (input) => {
    expect(() => parseAddress(input)).toThrow();
  });

  it("compresses the first equal-length IPv6 run and expands mapped IPv4", () => {
    expect(
      formatAddress(parseAddress("2001:0:0:aa:0:0:0b:0001").value, 128),
    ).toBe("2001::aa:0:0:b:1");
    const address = parseAddress("::FFFF:192.0.2.1");
    expect(formatAddress(address.value, 128)).toBe("::ffff:192.0.2.1");
    expect(formatAddress(address.value, 128, true)).toBe(
      "0000:0000:0000:0000:0000:ffff:c000:0201",
    );
  });

  it("validates prefixes and converts edge masks", () => {
    expect(wildcardMask("255.255.255.224")).toEqual({
      prefix: "/27",
      mask: "255.255.255.224",
      wildcard: "0.0.0.31",
    });
    expect(wildcardMask("/0").wildcard).toBe("255.255.255.255");
    expect(wildcardMask("192.0.2.5/32").wildcard).toBe("0.0.0.0");
    expect(() => wildcardMask("255.0.255.0")).toThrow(/contiguous/);
    expect(() => parseBlock("2001:db8::/129")).toThrow(/128/);
  });

  it("finds the minimal cover for unaligned boundaries", () => {
    expect(
      coverRange(parseAddress("192.0.2.5"), parseAddress("192.0.2.14")).map(
        formatBlock,
      ),
    ).toEqual([
      "192.0.2.5/32",
      "192.0.2.6/31",
      "192.0.2.8/30",
      "192.0.2.12/31",
      "192.0.2.14/32",
    ]);
    expect(() =>
      coverRange(parseAddress("192.0.2.5"), parseAddress("192.0.2.4")),
    ).toThrow(/start/);
    expect(() =>
      coverRange(parseAddress("192.0.2.5"), parseAddress("::1")),
    ).toThrow(/same IP version/);
  });

  it("merges blocks exactly and keeps gaps", () => {
    const input = [
      "192.0.2.64/26",
      "192.0.2.0/26",
      "192.0.2.0/26",
      "192.0.2.32/27",
      "192.0.2.192/26",
      "2001:db8::/127",
      "2001:db8::2/127",
    ];
    expect(aggregateBlocks(input.map(parseBlock)).map(formatBlock)).toEqual([
      "192.0.2.0/25",
      "192.0.2.192/26",
      "2001:db8::/126",
    ]);
  });

  it("distinguishes normalized equality, nesting, adjacency, and separation", () => {
    const parent = parseBlock("192.0.2.0/24");
    expect(relateBlocks(parent, parseBlock("192.0.2.37/24"))).toBe("Equal");
    expect(relateBlocks(parent, parseBlock("192.0.2.37/27"))).toBe(
      "First contains second",
    );
    expect(relateBlocks(parent, parseBlock("192.0.3.0/24"))).toBe("Adjacent");
    expect(relateBlocks(parent, parseBlock("192.0.4.0/24"))).toBe("Disjoint");
  });

  it("allocates largest VLSM blocks first and reports exact unused CIDRs", () => {
    const network = parseBlock("192.0.2.0/24");
    const requests = [
      { name: "Lab", hosts: 25n },
      { name: "Office", hosts: 61n },
      { name: "Guest", hosts: 13n },
    ];
    const plan = planVlsm(network, requests);
    expect(
      plan.allocations.map(({ name, block }) => [name, formatBlock(block)]),
    ).toEqual([
      ["Office", "192.0.2.0/26"],
      ["Lab", "192.0.2.64/27"],
      ["Guest", "192.0.2.96/28"],
    ]);
    expect(plan.unused.map(formatBlock)).toEqual([
      "192.0.2.112/28",
      "192.0.2.128/25",
    ]);
    expect(() => planVlsm(parseBlock("192.0.2.0/26"), requests)).toThrow(/fit/);
    expect(() => planVlsm(network, [requests[0], requests[0]])).toThrow(
      /unique/,
    );
    expect(
      formatBlock(
        planVlsm(
          parseBlock("192.0.2.0/31"),
          [{ name: "Link", hosts: 2n }],
          true,
        ).allocations[0].block,
      ),
    ).toBe("192.0.2.0/31");
  });

  it("uses longest IANA prefix matches and classifies multicast", () => {
    expect(classifyIp(parseAddress("192.0.0.9"))).toMatchObject({
      classification: "Port Control Protocol Anycast",
      reachability: "Yes",
    });
    expect(classifyIp(parseAddress("192.0.0.200"))).toMatchObject({
      classification: "IETF Protocol Assignments",
      reachability: "No",
    });
    expect(classifyIp(parseAddress("3fff::1"))).toMatchObject({
      classification: "Documentation",
      range: "3fff::/20",
    });
    expect(classifyIp(parseAddress("100.64.0.1")).classification).toBe(
      "Shared Address Space",
    );
    expect(classifyIp(parseAddress("ff02::1")).classification).toBe(
      "Multicast",
    );
  });

  it("recognizes MAC address bits and rejects mixed separators", () => {
    expect(formatMac("0211.2233.4455")).toMatchObject({
      colon: "02:11:22:33:44:55",
      delivery: "Unicast",
      administration: "Locally administered",
    });
    expect(formatMac("01-00-5E-00-00-01").delivery).toBe("Multicast");
    expect(formatMac("ffffffffffff").delivery).toBe("Broadcast");
    expect(() => formatMac("02-11:22-33-44-55")).toThrow();
  });
});
