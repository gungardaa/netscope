"use client";

import { LocalWorkspace, fieldText, type LocalTool } from "./local-workspace";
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
  type Block,
} from "@/lib/local/ip";
import { classifyIp } from "@/lib/local/ip-classification";

function lineBlocks(input: string, min: number, max: number) {
  const lines = input
    .trim()
    .split(/[\s,]+/)
    .filter(Boolean);
  if (lines.length < min || lines.length > max)
    throw new Error("Enter " + min + " to " + max + " CIDR blocks.");
  return lines.map(parseBlock);
}

const tools: Record<string, LocalTool> = {
  "subnet-calculator": {
    fields: [
      {
        name: "network",
        label: "IP address with CIDR prefix",
        example: "192.0.2.18/27",
        hint: "Accepts IPv4 and IPv6. For example, 2001:db8::1/64.",
      },
    ],
    run(form) {
      const block = parseBlock(fieldText(form, "network"));
      const range = subnet(block);
      const facts: [string, string][] = [
        ["Network", range.network],
        ["First address", range.first],
        ["Last address", range.last],
        ["Total addresses", range.addresses],
      ];
      if (range.mask) facts.push(["Subnet mask", range.mask]);
      if (range.broadcast) facts.push(["Broadcast", range.broadcast]);
      if (range.firstUsable && range.lastUsable && range.usable) {
        facts.push(
          ["First usable", range.firstUsable],
          ["Last usable", range.lastUsable],
          ["Usable addresses", range.usable],
        );
      }
      return {
        facts,
        warnings:
          block.width === 32 && block.prefix === 31
            ? ["Both addresses are usable on an IPv4 point-to-point link."]
            : undefined,
      };
    },
  },
  "vlsm-calculator": {
    fields: [
      {
        name: "network",
        label: "Parent IPv4 network",
        example: "192.0.2.0/24",
      },
      {
        name: "requests",
        label: "Subnet requirements",
        kind: "textarea",
        example: "Office, 60\nLab, 24\nGuest, 12",
        hint: "Enter up to 32 lines in name, host count format.",
      },
      {
        name: "small",
        label:
          "Allow /31 for point-to-point links and /32 for single addresses",
        kind: "checkbox",
      },
    ],
    run(form) {
      const lines = fieldText(form, "requests")
        .trim()
        .split(/\r?\n/)
        .filter((line) => line.trim());
      if (!lines.length || lines.length > 32)
        throw new Error("Enter 1 to 32 subnet requirements.");
      const requests = lines.map((line, index) => {
        const parts = /^([^,]+),\s*(\d{1,10})\s*$/.exec(line);
        if (!parts || parts[1].trim().length > 60)
          throw new Error(
            "Line " +
              (index + 1) +
              " needs a subnet name of up to 60 characters and a whole host count.",
          );
        return { name: parts[1].trim(), hosts: BigInt(parts[2]) };
      });
      const { allocations, unused } = planVlsm(
        parseBlock(fieldText(form, "network")),
        requests,
        form.has("small"),
      );
      return {
        facts: [
          ["Allocated subnets", String(allocations.length)],
          [
            "Unused address space",
            unused.map(formatBlock).join(", ") || "None",
          ],
        ],
        table: {
          headers: ["Subnet", "Network", "Usable range", "Usable addresses"],
          rows: allocations.map(({ name, block }) => {
            const info = subnet(block);
            return [
              name,
              info.network,
              info.firstUsable + " – " + info.lastUsable,
              info.usable!,
            ];
          }),
        },
      };
    },
  },
  "wildcard-mask-converter": {
    fields: [
      {
        name: "mask",
        label: "IPv4 mask or CIDR",
        example: "255.255.255.224",
        hint: "You can also enter /27 or 192.0.2.0/27.",
      },
    ],
    run(form) {
      const value = wildcardMask(fieldText(form, "mask"));
      return {
        facts: [
          ["Prefix", value.prefix],
          ["Subnet mask", value.mask],
          ["Wildcard mask", value.wildcard],
        ],
      };
    },
  },
  "ip-format-converter": {
    fields: [
      {
        name: "ip",
        label: "IP address",
        example: "2001:0DB8:0000:0000:0000:0000:0000:0042",
      },
    ],
    run(form) {
      const { value, width } = parseAddress(fieldText(form, "ip"));
      const facts: [string, string][] = [
        ["Canonical", formatAddress(value, width)],
        ["Decimal", value.toString()],
        ["Hexadecimal", "0x" + value.toString(16).padStart(width / 4, "0")],
      ];
      if (width === 32)
        facts.push([
          "IPv4-mapped IPv6",
          "::ffff:" + formatAddress(value, width),
        ]);
      if (width === 128) {
        facts.push(["Expanded", formatAddress(value, width, true)]);
        if (value >> 32n === 65535n)
          facts.push(["Embedded IPv4", formatAddress(value & 0xffffffffn, 32)]);
      }
      return {
        facts,
        warnings: [
          "These are address representations. Network connectivity depends on your configuration.",
        ],
      };
    },
  },
  "cidr-aggregator": {
    fields: [
      {
        name: "blocks",
        label: "CIDR blocks",
        kind: "textarea",
        example: "192.0.2.0/26\n192.0.2.64/26",
        hint: "Enter up to 128 blocks separated by spaces, commas, or new lines.",
      },
    ],
    run(form) {
      const blocks = aggregateBlocks(
        lineBlocks(fieldText(form, "blocks"), 1, 128),
      );
      return {
        facts: [["Aggregated blocks", String(blocks.length)]],
        text: blocks.map(formatBlock).join("\n"),
      };
    },
  },
  "ip-range-to-cidr": {
    fields: [
      { name: "first", label: "Start address", example: "192.0.2.5" },
      { name: "last", label: "End address", example: "192.0.2.14" },
    ],
    run(form) {
      const blocks = coverRange(
        parseAddress(fieldText(form, "first")),
        parseAddress(fieldText(form, "last")),
      );
      return {
        facts: [["CIDR blocks", String(blocks.length)]],
        text: blocks.map(formatBlock).join("\n"),
      };
    },
  },
  "cidr-overlap-containment": {
    fields: [
      {
        name: "blocks",
        label: "CIDR blocks",
        kind: "textarea",
        example: "192.0.2.0/24\n192.0.2.64/26\n192.0.3.0/24",
        hint: "Enter 2 to 32 blocks. Every pair is compared.",
      },
    ],
    run(form) {
      const blocks = lineBlocks(fieldText(form, "blocks"), 2, 32);
      const range = (block: Block) =>
        formatAddress(block.start, block.width) +
        " – " +
        formatAddress(block.end, block.width);
      const rows = blocks.flatMap((first, index) =>
        blocks
          .slice(index + 1)
          .map((second) => [
            formatBlock(first),
            range(first),
            formatBlock(second),
            range(second),
            relateBlocks(first, second),
          ]),
      );
      return {
        table: {
          headers: [
            "First network",
            "First range",
            "Second network",
            "Second range",
            "Relationship",
          ],
          rows,
        },
      };
    },
  },
  "ip-address-classification": {
    fields: [{ name: "ip", label: "IP address", example: "100.64.0.1" }],
    run(form) {
      const result = classifyIp(parseAddress(fieldText(form, "ip")));
      return {
        facts: [
          ["Classification", result.classification],
          ["Matching prefix", result.range ?? "None"],
          ["Globally reachable in registry", result.reachability],
          ["Registry version", result.registry.date],
        ],
        source: {
          name: "IANA Special-Purpose Address Registry",
          url: result.registry.url,
        },
        warnings: [
          "Address classification describes an address block. Reachability needs a separate network check.",
        ],
      };
    },
  },
  "mac-address-utility": {
    fields: [
      {
        name: "mac",
        label: "MAC address",
        example: "02:11:22:33:44:55",
        hint: "Accepts colon, hyphen, dotted, and compact hexadecimal notation.",
      },
    ],
    run(form) {
      const result = formatMac(fieldText(form, "mac"));
      return {
        facts: [
          ["Colon-separated", result.colon],
          ["Hyphen-separated", result.hyphen],
          ["Dotted", result.dotted],
          ["Delivery", result.delivery],
          ["Administration", result.administration],
        ],
      };
    },
  },
};

export default function IpWorkspace({ slug }: { slug: string }) {
  return <LocalWorkspace tool={tools[slug]} />;
}
