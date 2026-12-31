import type { LocalOutput } from "@/components/local-workspace";
import { byteLabel, offsetLabel } from "./bytes";
import type { CaptureFilters } from "./jobs";
import { observePacket, supportedLinks } from "./packet";

type CaptureRecord = {
  bytes: Uint8Array;
  original: number;
  link: number;
  timestamp?: number;
};
type EmitRecord = (record: CaptureRecord) => void;
const pcapMagics = new Map([
  [0xa1b2c3d4, { little: false, scale: 1000 }],
  [0xd4c3b2a1, { little: true, scale: 1000 }],
  [0xa1b23c4d, { little: false, scale: 1_000_000 }],
  [0x4d3cb2a1, { little: true, scale: 1_000_000 }],
]);
const maximumRecords = 100000;
const padded = (length: number) => Math.ceil(length / 4) * 4;

function corrupt(message: string, offset: number): never {
  throw new Error(message + " at " + offsetLabel(offset) + ".");
}

function timestamp(value: number) {
  return Number.isFinite(value) && Math.abs(value) <= 8.64e15
    ? value
    : undefined;
}

function readPcap(
  bytes: Uint8Array,
  view: DataView,
  magic: { little: boolean; scale: number },
  emit: EmitRecord,
) {
  if (bytes.length < 24) corrupt("Incomplete PCAP file header", 0);
  const { little, scale } = magic;
  if (view.getUint16(4, little) !== 2 || view.getUint16(6, little) !== 4)
    corrupt("This reader supports PCAP version 2.4", 4);
  const snapLength = view.getUint32(16, little);
  const link = view.getUint32(20, little) & 0xffff;
  if (!snapLength) corrupt("Invalid PCAP capture length", 16);
  for (let at = 24; at < bytes.length;) {
    if (bytes.length - at < 16) corrupt("Incomplete PCAP record header", at);
    const fraction = view.getUint32(at + 4, little);
    const captured = view.getUint32(at + 8, little);
    const original = view.getUint32(at + 12, little);
    const start = at + 16;
    if (
      captured > original ||
      captured > snapLength ||
      captured > bytes.length - start
    )
      corrupt("Invalid or truncated PCAP packet record", at);
    emit({
      bytes: bytes.subarray(start, start + captured),
      original,
      link,
      timestamp:
        fraction < scale * 1000
          ? timestamp(view.getUint32(at, little) * 1000 + fraction / scale)
          : undefined,
    });
    at = start + captured;
  }
}

type CaptureInterface = {
  link: number;
  limit: number;
  ticksPerSecond: number;
  offsetSeconds: bigint;
};

function readInterface(
  view: DataView,
  at: number,
  end: number,
  little: boolean,
): CaptureInterface {
  if (end - at < 20) corrupt("Incomplete PCAPNG interface block", at);
  const entry: CaptureInterface = {
    link: view.getUint16(at + 8, little),
    limit: view.getUint32(at + 12, little),
    ticksPerSecond: 1_000_000,
    offsetSeconds: 0n,
  };
  const optionsEnd = end - 4;
  for (let cursor = at + 16; cursor < optionsEnd;) {
    if (optionsEnd - cursor < 4)
      corrupt("Incomplete PCAPNG interface option", cursor);
    const kind = view.getUint16(cursor, little);
    const size = view.getUint16(cursor + 2, little);
    const data = cursor + 4;
    if (padded(size) > optionsEnd - data)
      corrupt("Invalid PCAPNG interface option length", cursor);
    if (kind === 0) {
      if (size) corrupt("Invalid PCAPNG end-of-options marker", cursor);
      break;
    }
    if (kind === 9) {
      if (size !== 1)
        corrupt("Invalid PCAPNG timestamp resolution option", cursor);
      const resolution = view.getUint8(data);
      entry.ticksPerSecond =
        resolution & 128 ? 2 ** (resolution & 127) : 10 ** resolution;
    } else if (kind === 14) {
      if (size !== 8) corrupt("Invalid PCAPNG timestamp offset option", cursor);
      entry.offsetSeconds = view.getBigInt64(data, little);
    }
    cursor = data + padded(size);
  }
  return entry;
}

function readPcapNg(bytes: Uint8Array, view: DataView, emit: EmitRecord) {
  let little: boolean | undefined;
  let interfaces: CaptureInterface[] = [];
  let otherBlocks = 0;
  for (let at = 0; at < bytes.length;) {
    if (bytes.length - at < 12) corrupt("Incomplete PCAPNG block header", at);
    const section = view.getUint32(at) === 0x0a0d0d0a;
    if (section) {
      const order = view.getUint32(at + 8);
      if (order !== 0x1a2b3c4d && order !== 0x4d3c2b1a)
        corrupt("Invalid PCAPNG byte order marker", at + 8);
      little = order === 0x4d3c2b1a;
      interfaces = [];
    }
    if (little === undefined) corrupt("PCAPNG section header missing", at);
    const kind = view.getUint32(at, little);
    const length = view.getUint32(at + 4, little);
    if (length < 12 || length % 4 || length > bytes.length - at)
      corrupt("Invalid or truncated PCAPNG block length", at);
    const end = at + length;
    if (view.getUint32(end - 4, little) !== length)
      corrupt("PCAPNG block lengths disagree", at);

    if (section) {
      if (length < 28 || view.getUint16(at + 12, little) !== 1)
        corrupt("This reader supports PCAPNG major version 1", at);
    } else if (kind === 1) {
      if (interfaces.length >= 256)
        corrupt("The section exceeds 256 PCAPNG interfaces", at);
      interfaces.push(readInterface(view, at, end, little));
    } else if (kind === 6 || kind === 2) {
      if (length < 32) corrupt("Incomplete PCAPNG packet block", at);
      const id =
        kind === 2
          ? view.getUint16(at + 8, little)
          : view.getUint32(at + 8, little);
      const captureInterface = interfaces[id];
      if (!captureInterface)
        corrupt("PCAPNG packet references an unknown interface", at);
      const ticks =
        (BigInt(view.getUint32(at + 12, little)) << 32n) +
        BigInt(view.getUint32(at + 16, little));
      const captured = view.getUint32(at + 20, little);
      const original = view.getUint32(at + 24, little);
      if (
        captured > original ||
        (captureInterface.limit && captured > captureInterface.limit) ||
        padded(captured) > length - 32
      )
        corrupt("Invalid or truncated PCAPNG packet length", at);
      const atMs =
        (Number(ticks) / captureInterface.ticksPerSecond +
          Number(captureInterface.offsetSeconds)) *
        1000;
      emit({
        bytes: bytes.subarray(at + 28, at + 28 + captured),
        original,
        link: captureInterface.link,
        timestamp: timestamp(atMs),
      });
    } else if (kind === 3) {
      if (length < 16 || !interfaces[0])
        corrupt("Invalid PCAPNG simple packet block", at);
      const captureInterface = interfaces[0];
      const original = view.getUint32(at + 8, little);
      const captured = Math.min(original, captureInterface.limit || original);
      if (padded(captured) !== length - 16)
        corrupt("Invalid PCAPNG simple packet length", at);
      emit({
        bytes: bytes.subarray(at + 12, at + 12 + captured),
        original,
        link: captureInterface.link,
      });
    } else {
      otherBlocks++;
    }
    at = end;
  }
  return otherBlocks;
}

function counts(map: Map<string, number>, max: number) {
  return [...map]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, max)
    .map(([name, count]) => [name, String(count)]);
}

function endpoint(address: string, port: number | undefined) {
  if (port === undefined) return address;
  return (address.includes(":") ? "[" + address + "]" : address) + ":" + port;
}

export type CaptureOutput = LocalOutput & {
  capture: {
    packets: number;
    timeRange?: { first: number; durationSeconds: number };
    protocols: string[];
    conversations: string[];
  };
};

export function inspectCapture(
  bytes: Uint8Array,
  sample = false,
  filters?: CaptureFilters,
): CaptureOutput {
  if (bytes.length < 4)
    throw new Error("Choose a nonempty PCAP or PCAPNG capture.");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = view.getUint32(0);
  const pcap = pcapMagics.get(magic);
  const ng = magic === 0x0a0d0d0a;
  if (!ng && !pcap)
    throw new Error(
      "The file does not start with a supported PCAP or PCAPNG header.",
    );

  const protocols = new Map<string, number>();
  const links = new Map<string, number>();
  const coverage = new Map<string, number>();
  const endpoints = new Map<string, number>();
  const conversations = new Map<string, number>();
  const times: number[] = [];
  let first = Infinity;
  let last = -Infinity;
  let scanned = 0;
  let packets = 0;
  let captured = 0;
  let original = 0;
  let sliced = 0;
  let capped = false;

  function add(map: Map<string, number>, key: string, limit = 20000) {
    const count = map.get(key);
    if (count !== undefined) map.set(key, count + 1);
    else if (map.size < limit) map.set(key, 1);
    else capped = true;
  }

  const emit: EmitRecord = ({
    bytes: packet,
    original: length,
    link,
    timestamp: at,
  }) => {
    if (++scanned > maximumRecords)
      throw new Error("Use a capture with at most 100,000 packet records.");
    if (filters?.time) {
      if (at === undefined) return;
      const { captureStart, from, to } = filters.time;
      const seconds = (at - captureStart) / 1000;
      if (
        (from !== undefined && seconds < from) ||
        (to !== undefined && seconds > to)
      )
        return;
    }
    const observed = observePacket(packet, link);
    if (filters?.protocol && observed.protocol !== filters.protocol) return;

    let conversation: string | undefined;
    if (observed.source && observed.destination) {
      const pair = [
        endpoint(observed.source, observed.sourcePort),
        endpoint(observed.destination, observed.destinationPort),
      ].sort();
      conversation = `${pair.join(" ↔ ")} (${observed.protocol})`;
    }
    if (filters?.conversation && conversation !== filters.conversation) return;

    packets++;
    captured += packet.length;
    original += length;
    if (packet.length < length) sliced++;
    if (at !== undefined) {
      times.push(at);
      first = Math.min(first, at);
      last = Math.max(last, at);
    }
    add(
      links,
      String(link) +
        (supportedLinks.has(link) ? " (supported)" : " (unsupported)"),
    );
    add(coverage, observed.coverage);
    add(protocols, observed.protocol);
    if (observed.source) add(endpoints, observed.source);
    if (observed.destination) add(endpoints, observed.destination);
    if (conversation) add(conversations, conversation);
  };

  let otherBlocks = 0;
  if (pcap) readPcap(bytes, view, pcap, emit);
  else otherBlocks = readPcapNg(bytes, view, emit);
  const interval = Math.max(1, Math.ceil((last - first + 1) / 20));
  const slots = new Map<number, number>();
  if (times.length) {
    for (const time of times) {
      const slot = Math.floor((time - first) / interval);
      slots.set(slot, (slots.get(slot) ?? 0) + 1);
    }
  }
  const utc = (value: number) =>
    timestamp(value) === undefined
      ? "Unavailable"
      : new Date(value).toISOString();
  const protocolRows = counts(protocols, 20);
  const conversationRows = counts(conversations, 15);

  return {
    capture: {
      packets,
      timeRange: times.length
        ? { first, durationSeconds: (last - first) / 1000 }
        : undefined,
      protocols: protocolRows.map(([name]) => name),
      conversations: conversationRows.map(([name]) => name),
    },
    facts: [
      ["Format", ng ? "PCAPNG" : "PCAP 2.4"],
      ["Packets", packets.toLocaleString("en-US")],
      ["Captured bytes", byteLabel(captured)],
      ["Reported original bytes", byteLabel(original)],
      ["Records sliced by capture", String(sliced)],
      ["Packets with timestamp", String(times.length)],
      ["First timestamp (UTC)", utc(first)],
      ["Last timestamp (UTC)", utc(last)],
    ],
    tables: [
      {
        title: "Decode coverage",
        headers: ["Status", "Packets"],
        rows: counts(coverage, 8),
      },
      {
        title: "Link types",
        headers: ["LINKTYPE", "Packets"],
        rows: counts(links, 15),
      },
      {
        title: "Protocol distribution",
        headers: ["Protocol", "Packets"],
        rows: protocolRows,
      },
      {
        title: "Top endpoints",
        headers: ["Address", "Appearances"],
        rows: counts(endpoints, 15),
      },
      {
        title: "Top conversations",
        headers: ["Endpoint pair and protocol", "Packets"],
        rows: conversationRows,
      },
      {
        title: "Packet timeline",
        headers: ["Interval start (UTC)", "Packets"],
        rows: [...slots]
          .sort((a, b) => a[0] - b[0])
          .map(([slot, count]) => [
            utc(first + slot * interval),
            String(count),
          ]),
      },
    ],
    freshness: "imported",
    source: {
      name: sample ? "Built-in synthetic capture" : "Imported capture file",
    },
    warnings: [
      "Coverage reports the headers available in each capture record. Payloads, encryption, and stream reassembly are outside this summary.",
      "Traffic to or from port 53 is labeled by port. Use Packet Frame Decoder to inspect one DNS message.",
      ...(times.length
        ? [
            "Timeline timestamps show UTC milliseconds. Up to 20 populated intervals of " +
              interval.toLocaleString("en-US") +
              " ms each are shown.",
          ]
        : []),
      ...(otherBlocks
        ? [
            "Skipped " +
              otherBlocks +
              " other PCAPNG " +
              (otherBlocks === 1 ? "block." : "blocks."),
          ]
        : []),
      ...(capped
        ? [
            "Grouping tables retain the first 20,000 distinct values per group. Packet totals include every record in this view.",
          ]
        : []),
    ],
  };
}
