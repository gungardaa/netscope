import { toHex } from "../encoding";
import { byteLabel } from "./bytes";
import { decodeDns, ipAddress } from "./dns-packet";
import type { LocalOutput } from "@/components/local-workspace";

export const supportedLinks = new Set([1, 101, 113, 228, 229, 276]);
const protocolNames: Record<number, string> = {
  1: "ICMP",
  6: "TCP",
  17: "UDP",
  47: "GRE",
  50: "ESP",
  58: "ICMPv6",
  59: "No next header",
};
type Coverage = "Decoded" | "Unsupported" | "Truncated" | "Malformed";
export type PacketObservation = {
  coverage: Coverage;
  protocol: string;
  source?: string;
  destination?: string;
  sourcePort?: number;
  destinationPort?: number;
  note?: string;
};
type Layer = { title: string; rows: string[][] };
class PacketIssue extends Error {
  constructor(
    readonly coverage: Exclude<Coverage, "Decoded">,
    message: string,
  ) {
    super(message);
  }
}

const unsupported = (message: string): never => {
  throw new PacketIssue("Unsupported", message);
};
const malformed = (message: string): never => {
  throw new PacketIssue("Malformed", message);
};
const knownExtensions = new Map([
  [0, "Hop-by-hop"],
  [43, "Routing"],
  [44, "Fragment"],
  [51, "Authentication"],
  [60, "Destination options"],
]);
const etherLabel = (type: number) => "0x" + type.toString(16).padStart(4, "0");

function parse(
  bytes: Uint8Array,
  link: number,
  packet: PacketObservation,
  layers?: Layer[],
) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const require = (end: number, at: number, length: number, header: string) => {
    if (at + length > end)
      throw new PacketIssue("Truncated", "The " + header + " is incomplete.");
  };
  const read = (at: number) => view.getUint16(at);
  const mac = (at: number) =>
    toHex(bytes.subarray(at, at + 6))
      .match(/../g)!
      .join(":");
  let start = 0;
  let type = 0;
  if (link === 1) {
    require(bytes.length, 0, 14, "Ethernet header");
    packet.destination = mac(0);
    packet.source = mac(6);
    type = read(12);
    start = 14;
    const tags: string[][] = [];
    for (let index = 0; type === 0x8100 || type === 0x88a8; index++) {
      if (index === 4)
        unsupported("More than four VLAN tags are outside this decoder.");
      require(bytes.length, start, 4, "VLAN tag");
      tags.push(["VLAN ID", String(read(start) & 4095)]);
      type = read(start + 2);
      start += 4;
    }
    layers?.push({
      title: "Ethernet",
      rows: [
        ["Source MAC", packet.source],
        ["Destination MAC", packet.destination],
        ...tags,
        ["EtherType", etherLabel(type)],
      ],
    });
  } else if (link === 113 || link === 276) {
    start = link === 113 ? 16 : 20;
    require(bytes.length, 0, start, "Linux cooked header");
    type = read(link === 113 ? 14 : 0);
    layers?.push({
      title: link === 113 ? "Linux cooked v1" : "Linux cooked v2",
      rows: [["Protocol type", etherLabel(type)]],
    });
  } else if (link === 101 || link === 228 || link === 229) {
    require(bytes.length, 0, 1, "IP header");
    const version = bytes[0] >> 4;
    if (version !== 4 && version !== 6)
      malformed("The raw packet does not start with IPv4 or IPv6.");
    if ((link === 228 && version !== 4) || (link === 229 && version !== 6))
      malformed("The raw IP version differs from the recorded link type.");
    type = version === 4 ? 0x0800 : 0x86dd;
  } else {
    unsupported("Link type " + link + " is outside this decoder.");
  }
  if (type !== 0x0800 && type !== 0x86dd) {
    packet.protocol = "EtherType " + etherLabel(type);
    unsupported(packet.protocol + " is outside this decoder.");
  }

  let protocol: number;
  let offset: number;
  let end: number;
  if (type === 0x0800) {
    packet.protocol = "IPv4";
    require(bytes.length, start, 20, "IPv4 header");
    const headerSize = (bytes[start] & 15) * 4;
    const totalSize = read(start + 2);
    if (bytes[start] >> 4 !== 4 || headerSize < 20 || totalSize < headerSize)
      malformed("Invalid IPv4 header length or version.");
    protocol = bytes[start + 9];
    packet.source = ipAddress(view, start + 12, 4);
    packet.destination = ipAddress(view, start + 16, 4);
    const fragment = read(start + 6);
    offset = start + headerSize;
    end = start + totalSize;
    layers?.push({
      title: "IPv4",
      rows: [
        ["Source", packet.source],
        ["Destination", packet.destination],
        ["Header bytes", String(headerSize)],
        ["Total bytes", String(totalSize)],
        ["TTL", String(bytes[start + 8])],
        ["Protocol number", String(protocol)],
        ["Fragment offset (bytes)", String((fragment & 8191) * 8)],
        ["More fragments", fragment & 8192 ? "Yes" : "No"],
      ],
    });
    require(bytes.length, start, totalSize, "IPv4 packet");
    if (fragment & 0x3fff)
      unsupported("IPv4 fragment transport decoding requires reassembly.");
  } else {
    packet.protocol = "IPv6";
    require(bytes.length, start, 40, "IPv6 header");
    if (bytes[start] >> 4 !== 6) malformed("Invalid IPv6 version.");
    const payload = read(start + 4);
    protocol = bytes[start + 6];
    packet.source = ipAddress(view, start + 8, 16);
    packet.destination = ipAddress(view, start + 24, 16);
    offset = start + 40;
    end = offset + payload;
    layers?.push({
      title: "IPv6",
      rows: [
        ["Source", packet.source],
        ["Destination", packet.destination],
        ["Payload bytes", String(payload)],
        ["Hop limit", String(bytes[start + 7])],
        ["Next header", String(protocol)],
      ],
    });
    if (!payload && protocol !== 59)
      unsupported("IPv6 jumbograms are outside this decoder.");
    require(bytes.length, offset, payload, "IPv6 payload");
    const extensions: string[][] = [];
    while (knownExtensions.has(protocol)) {
      if (extensions.length === 8)
        unsupported("IPv6 extension header limit reached.");
      require(end, offset, protocol === 44 ? 8 : 2, "IPv6 extension header");
      const length =
        protocol === 44
          ? 8
          : protocol === 51
            ? (bytes[offset + 1] + 2) * 4
            : (bytes[offset + 1] + 1) * 8;
      if (protocol === 51 && length < 12)
        malformed("Invalid IPv6 authentication header length.");
      require(end, offset, length, "IPv6 extension header");
      extensions.push([knownExtensions.get(protocol)!, byteLabel(length)]);
      if (protocol === 44 && read(offset + 2) & 0xfff9) {
        layers?.push({ title: "IPv6 extensions", rows: extensions });
        unsupported("IPv6 fragment transport decoding requires reassembly.");
      }
      protocol = bytes[offset];
      offset += length;
    }
    if (extensions.length)
      layers?.push({ title: "IPv6 extensions", rows: extensions });
  }

  packet.protocol = protocolNames[protocol] ?? "IP protocol " + protocol;
  if (protocol === 1 || protocol === 58) {
    require(end, offset, 4, "ICMP header");
    const icmpType = bytes[offset];
    const echo =
      protocol === 1
        ? icmpType === 8 || icmpType === 0
        : icmpType === 128 || icmpType === 129;
    const rows = [
      ["Type", String(icmpType)],
      ["Code", String(bytes[offset + 1])],
      ["Checksum field", etherLabel(read(offset + 2))],
    ];
    if (echo) {
      require(end, offset, 8, "ICMP echo header");
      rows.push(
        ["Identifier", String(read(offset + 4))],
        ["Sequence", String(read(offset + 6))],
      );
    }
    layers?.push({ title: packet.protocol, rows });
    return;
  }
  if (protocol === 59) return;
  if (protocol !== 6 && protocol !== 17)
    unsupported(
      protocol === 50
        ? "Encrypted ESP payload was left unanalyzed."
        : "Transport protocol " + protocol + " is outside this decoder.",
    );

  const isTcp = protocol === 6;
  require(end, offset, isTcp ? 20 : 8, packet.protocol + " header");
  packet.sourcePort = read(offset);
  packet.destinationPort = read(offset + 2);
  const fields = [
    ["Source port", String(packet.sourcePort)],
    ["Destination port", String(packet.destinationPort)],
  ];
  if (isTcp) {
    const headerSize = (bytes[offset + 12] >> 4) * 4;
    if (headerSize < 20) malformed("Invalid TCP header length.");
    require(end, offset, headerSize, "TCP header");
    const flags = bytes[offset + 13];
    const labels = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"];
    fields.push(
      ["Sequence", String(view.getUint32(offset + 4))],
      ["Acknowledgment", String(view.getUint32(offset + 8))],
      [
        "Flags",
        labels.filter((_, index) => (flags & (1 << index)) !== 0).join(", ") ||
          "None",
      ],
      ["Window", String(read(offset + 14))],
      ["Header bytes", String(headerSize)],
    );
    offset += headerSize;
  } else {
    const length = read(offset + 4);
    if (length < 8 || offset + length > end)
      malformed("Invalid UDP length for the IP payload.");
    end = offset + length;
    fields.push(["Datagram bytes", String(length)]);
    offset += 8;
  }
  fields.push(["Payload bytes", String(end - offset)]);
  layers?.push({ title: packet.protocol, rows: fields });
  if (
    (packet.sourcePort !== 53 && packet.destinationPort !== 53) ||
    offset === end
  )
    return;
  if (!layers) {
    packet.protocol += "/53";
    return;
  }
  if (isTcp) {
    require(end, offset, 2, "DNS over TCP length prefix");
    const length = read(offset);
    offset += 2;
    if (offset + length > end)
      unsupported("Reassemble TCP segments to inspect this DNS message.");
    end = offset + length;
  }
  try {
    layers.push({ title: "DNS", rows: decodeDns(bytes.subarray(offset, end)) });
  } catch (error) {
    malformed(error instanceof Error ? error.message : "Invalid DNS message.");
  }
}

export function observePacket(
  bytes: Uint8Array,
  link: number,
  layers?: Layer[],
): PacketObservation {
  const packet: PacketObservation = {
    coverage: "Decoded",
    protocol: "Unclassified",
  };
  try {
    parse(bytes, link, packet, layers);
  } catch (error) {
    if (!(error instanceof PacketIssue)) throw error;
    packet.coverage = error.coverage;
    packet.note = error.message;
  }
  return packet;
}

export function inspectFrame(bytes: Uint8Array, link: number): LocalOutput {
  if (!bytes.length)
    throw new Error("Paste hexadecimal bytes or choose a nonempty frame.");
  const layers: Layer[] = [];
  const packet = observePacket(bytes, link, layers);
  return {
    facts: [
      ["Frame size", byteLabel(bytes.length)],
      ["Coverage", packet.coverage],
      ["Protocol", packet.protocol],
    ],
    tables: layers.map(({ title, rows }) => ({
      title,
      rows,
      headers: ["Field", "Value"],
    })),
    freshness: "imported",
    warnings: [
      ...(packet.note ? [packet.note] : []),
      "The decoder reads supported headers. Checksums, encrypted payloads, and stream reassembly are outside its scope.",
    ],
  };
}
