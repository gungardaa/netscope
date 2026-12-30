import { parseAddress } from "./ip";

type Hop = {
  number: number;
  addresses: string[];
  families: ("IPv4" | "IPv6")[];
  probes: string[];
};
const hopLimit = 128;
export const traceLimit = 64 * 1024;

export function parseTrace(text: string): {
  hops: Hop[];
  skipped: number;
  format: string;
} {
  const hops: Hop[] = [];
  let skipped = 0;
  let format = "Traceroute text";
  for (const line of text.split(/\r\n|\r|\n/)) {
    if (/^\s*Tracing route to\b/i.test(line)) format = "Windows tracert";
    else if (/^\s*traceroute(?:6)? to\b/i.test(line))
      format = "Unix traceroute";
    const match = /^\s*(\d{1,3})\s+(.+)$/.exec(line);
    if (!match) continue;
    const number = Number(match[1]);
    const row = match[2];
    const probes = [
      ...row.matchAll(/(?:<\s*)?\d+(?:[.,]\d+)?\s*ms\b|\*/gi),
    ].map((probe) => probe[0].trim().replace(/\s+/g, " "));
    if (number < 1 || number > 255 || !probes.length) {
      skipped++;
      continue;
    }
    if (hops.length >= hopLimit) throw new Error("Import up to 128 hop rows.");
    const addresses = new Map<string, "IPv4" | "IPv6">();
    for (const token of row.split(/[\s()[\],]+/)) {
      if (!(token.includes(":") || /^\d+(?:\.\d+){3}$/.test(token))) continue;
      try {
        // Keep the interface zone from the report when present.
        const input = token.split("%")[0];
        const { width } = parseAddress(input);
        addresses.set(token, width === 128 ? "IPv6" : "IPv4");
      } catch {
        // Some tokens can be annotations instead of addresses.
      }
    }
    hops.push({
      number,
      addresses: [...addresses.keys()],
      families: [...new Set(addresses.values())],
      probes,
    });
  }
  if (!hops.length)
    throw new Error(
      "No hop rows were found. Import Windows tracert or Unix traceroute output.",
    );
  return { hops, skipped, format };
}

export function readTraceFile(data: ArrayBuffer) {
  const bytes = new Uint8Array(data);
  const encoding =
    bytes[0] === 0xff && bytes[1] === 0xfe
      ? "utf-16le"
      : bytes[0] === 0xfe && bytes[1] === 0xff
        ? "utf-16be"
        : "utf-8";
  try {
    return new TextDecoder(encoding, { fatal: true }).decode(bytes);
  } catch {
    throw new Error(
      "Save the traceroute file as UTF-8 or UTF-16 with a byte order mark.",
    );
  }
}
