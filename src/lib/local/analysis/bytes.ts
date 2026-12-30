import { fromHex, toHex, utf8 } from "../encoding";
import { hashBytes } from "../crypto-tools";
import type { LocalOutput } from "@/components/local-workspace";

export function loadBytes(
  input: { text: string; file?: ArrayBuffer },
  hex = false,
) {
  return input.file
    ? new Uint8Array(input.file)
    : hex
      ? fromHex(input.text)
      : utf8(input.text);
}

export function offsetLabel(offset: number) {
  return "0x" + offset.toString(16).toUpperCase().padStart(8, "0");
}

export function byteLabel(count: number) {
  return count.toLocaleString("en-US") + " bytes";
}

export function inspectHex(bytes: Uint8Array, offset: number): LocalOutput {
  if (!bytes.length)
    throw new Error("Enter hexadecimal bytes or choose a nonempty file.");
  if (offset >= bytes.length)
    throw new Error("Choose an offset within the input.");
  const rows: string[][] = [];
  const start = Math.floor(offset / 16) * 16;
  const end = Math.min(bytes.length, start + 256);
  for (let index = start; index < end; index += 16) {
    const line = bytes.subarray(index, index + 16);
    rows.push([
      offsetLabel(index),
      Array.from(line, (byte) =>
        byte.toString(16).toUpperCase().padStart(2, "0"),
      ).join(" "),
      Array.from(line, (byte) =>
        byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : ".",
      ).join(""),
    ]);
  }
  const view = new DataView(
    bytes.buffer,
    bytes.byteOffset + offset,
    bytes.length - offset,
  );
  const integers = [1, 2, 4, 8]
    .filter((size) => size <= view.byteLength)
    .map((size) => {
      function unsigned(little: boolean) {
        switch (size) {
          case 1:
            return BigInt(view.getUint8(0));
          case 2:
            return BigInt(view.getUint16(0, little));
          case 4:
            return BigInt(view.getUint32(0, little));
          default:
            return view.getBigUint64(0, little);
        }
      }
      const big = unsigned(false);
      const little = unsigned(true);
      return [
        String(size * 8),
        String(big),
        String(little),
        String(BigInt.asIntN(size * 8, big)),
        String(BigInt.asIntN(size * 8, little)),
      ];
    });
  return {
    facts: [
      ["Size", byteLabel(bytes.length)],
      ["Selected offset", offsetLabel(offset)],
      ["Visible range", offsetLabel(start) + " to " + offsetLabel(end - 1)],
    ],
    tables: [
      { title: "Byte window", headers: ["Offset", "Hex", "ASCII"], rows },
      {
        title: "Integers at selected offset",
        headers: [
          "Bits",
          "Big-endian unsigned",
          "Little-endian unsigned",
          "Big-endian signed",
          "Little-endian signed",
        ],
        rows: integers,
      },
    ],
    warnings:
      end < bytes.length || start > 0
        ? ["Change the offset to view a different 256-byte window."]
        : undefined,
  };
}

function shannon(counts: Uint32Array, length: number) {
  let bits = 0;
  for (const count of counts) {
    if (!count) continue;
    const fraction = count / length;
    bits -= fraction * Math.log2(fraction);
  }
  return bits;
}

export function inspectEntropy(
  bytes: Uint8Array,
  blockSize: number,
): LocalOutput {
  if (!bytes.length)
    throw new Error("Enter text or choose a nonempty file to measure entropy.");
  const total = new Uint32Array(256);
  const block = new Uint32Array(256);
  const rows: string[][] = [];
  const blocks = Math.ceil(bytes.length / blockSize);
  let min = 8;
  let max = 0;
  for (let start = 0; start < bytes.length; start += blockSize) {
    const end = Math.min(start + blockSize, bytes.length);
    block.fill(0);
    for (let index = start; index < end; index++) {
      total[bytes[index]]++;
      block[bytes[index]]++;
    }
    const value = shannon(block, end - start);
    min = Math.min(min, value);
    max = Math.max(max, value);
    if (rows.length < 128)
      rows.push([offsetLabel(start), String(end - start), value.toFixed(3)]);
  }
  return {
    facts: [
      ["Size", byteLabel(bytes.length)],
      [
        "Overall entropy",
        shannon(total, bytes.length).toFixed(3) + " bits per byte",
      ],
      [
        "Block entropy range",
        min.toFixed(3) + " to " + max.toFixed(3) + " bits per byte",
      ],
      ["Blocks measured", String(blocks)],
    ],
    tables: [
      {
        title: "Entropy by block",
        headers: ["Offset", "Bytes", "Bits per byte"],
        rows,
      },
    ],
    warnings: [
      "Shannon entropy measures byte distribution on a scale from 0 to 8. Encryption and malware classification require separate evidence.",
      ...(blocks > rows.length
        ? [
            "Overall and range include every block. The table shows the first 128.",
          ]
        : []),
    ],
  };
}

const signatures: readonly [string, string][] = [
  ["89504e470d0a1a0a", "PNG image"],
  ["ffd8ff", "JPEG image"],
  ["474946383761", "GIF87a image"],
  ["474946383961", "GIF89a image"],
  ["255044462d", "PDF document"],
  ["504b0304", "ZIP container"],
  ["504b0506", "Empty ZIP archive"],
  ["1f8b08", "Gzip stream"],
  ["377abcaf271c", "7-Zip archive"],
  ["7f454c46", "ELF binary"],
  ["0061736d", "WebAssembly binary"],
  ["53514c69746520666f726d6174203300", "SQLite database"],
  ["4f676753", "Ogg container"],
  ["664c6143", "FLAC audio"],
  ["a1b2c3d4", "PCAP capture"],
  ["d4c3b2a1", "PCAP capture"],
  ["a1b23c4d", "Nanosecond PCAP capture"],
  ["4d3cb2a1", "Nanosecond PCAP capture"],
  ["0a0d0d0a", "PCAPNG capture"],
];

function identify(bytes: Uint8Array) {
  const prefix = toHex(bytes.subarray(0, 16));
  if (prefix.startsWith("52494646")) {
    const type = prefix.slice(16, 24);
    if (type === "57454250") return "RIFF WebP image";
    if (type === "57415645") return "RIFF WAVE audio";
    return "RIFF container";
  }
  if (prefix.startsWith("4d5a") && bytes.length >= 64) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const offset = view.getUint32(60, true);
    if (offset <= bytes.length - 4 && view.getUint32(offset) === 0x50450000)
      return "Windows PE binary";
    return "DOS MZ header";
  }
  return (
    signatures.find(([magic]) => prefix.startsWith(magic))?.[1] ??
    "No known signature hint"
  );
}

export async function inspectFile(file: ArrayBuffer): Promise<LocalOutput> {
  const bytes = new Uint8Array(file);
  return {
    facts: [
      ["Size", byteLabel(bytes.length)],
      ["Signature hint", identify(bytes)],
      ["SHA-256", await hashBytes(file, "SHA-256")],
      ["First bytes", toHex(bytes.subarray(0, 16)) || "Empty file"],
    ],
    warnings: [
      "A matching signature suggests a format. The file contents and safety require a separate assessment.",
    ],
  };
}
