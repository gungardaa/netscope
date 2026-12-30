import { decodeHTMLStrict, encodeHTML } from "entities";

export function utf8(text: string): Uint8Array<ArrayBuffer> {
  if (!text.isWellFormed())
    throw new Error("The input contains an invalid Unicode character.");
  return new TextEncoder().encode(text);
}

export function readUtf8(bytes: Uint8Array) {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      bytes,
    );
  } catch {
    throw new Error(
      "These bytes are not valid UTF-8. Choose Hex bytes for the output.",
    );
  }
}

export function toHex(bytes: Uint8Array) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

export function fromHex(text: string) {
  const value = text.replace(/\s/g, "");
  if (!/^(?:[a-f0-9]{2})*$/i.test(value))
    throw new Error(
      "Enter complete hexadecimal bytes, with two digits per byte.",
    );
  return Uint8Array.from(value.match(/../g) ?? [], (pair) =>
    parseInt(pair, 16),
  );
}

const alphabets = {
  base64: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
  base64url: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
  base32: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
};

type Base = keyof typeof alphabets;

function encodeBase(bytes: Uint8Array, kind: Base) {
  const alphabet = alphabets[kind];
  const width = kind === "base32" ? 5 : 6;
  const mask = (1 << width) - 1;
  let bits = 0;
  let buffer = 0;
  let output = "";
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= width) {
      bits -= width;
      output += alphabet[(buffer >> bits) & mask];
    }
  }
  if (bits) output += alphabet[(buffer << (width - bits)) & mask];
  if (kind === "base64url") return output;
  const multiple = kind === "base32" ? 8 : 4;
  return output.padEnd(Math.ceil(output.length / multiple) * multiple, "=");
}

export function decodeBase(input: string, kind: Base) {
  const alphabet = alphabets[kind];
  const width = kind === "base32" ? 5 : 6;
  const multiple = kind === "base32" ? 8 : 4;
  const text = input.replace(/\s/g, "");
  const symbols = text.replace(/=+$/, "");
  const padding = text.length - symbols.length;
  if (
    padding &&
    padding !== (multiple - (symbols.length % multiple)) % multiple
  ) {
    throw new Error("The Base encoding has invalid padding.");
  }
  let buffer = 0;
  let bits = 0;
  const bytes = new Uint8Array(Math.floor((symbols.length * width) / 8));
  let index = 0;
  for (const symbol of symbols) {
    const digit = alphabet.indexOf(
      kind === "base32" ? symbol.toUpperCase() : symbol,
    );
    if (digit < 0)
      throw new Error(
        "The input contains characters outside the selected alphabet.",
      );
    buffer = (buffer << width) | digit;
    bits += width;
    if (bits >= 8) {
      bits -= 8;
      bytes[index++] = (buffer >> bits) & 255;
    }
  }
  if (bits >= width || (buffer & ((1 << bits) - 1)) !== 0) {
    throw new Error("The input has an incomplete or noncanonical final byte.");
  }
  return bytes;
}

export const encodingOptions = [
  ["base64", "Base64"],
  ["base64url", "Base64url"],
  ["base32", "Base32"],
  ["hex", "Hex"],
  ["url", "URL component"],
  ["html", "HTML entities"],
  ["binary", "Binary"],
  ["unicode", "Unicode code points"],
  ["ascii", "ASCII decimal"],
  ["rot13", "ROT13"],
  ["defang", "Defang / refang"],
] as const;

function convertCodePoints(text: string, ascii: boolean, decode: boolean) {
  if (decode) {
    const tokens = text.trim() ? text.trim().split(/\s+/) : [];
    return tokens
      .map((token) => {
        const valid = ascii
          ? /^\d{1,3}$/.test(token)
          : /^U\+[0-9a-f]{1,6}$/i.test(token);
        const point = ascii ? Number(token) : parseInt(token.slice(2), 16);
        if (
          !valid ||
          point > (ascii ? 127 : 0x10ffff) ||
          (point >= 0xd800 && point <= 0xdfff)
        ) {
          throw new Error(
            ascii
              ? "Enter space-separated ASCII codes from 0 to 127."
              : "Enter valid code points such as U+0041.",
          );
        }
        return String.fromCodePoint(point);
      })
      .join("");
  }
  return Array.from(text, (symbol) => {
    const point = symbol.codePointAt(0)!;
    if (ascii && point > 127)
      throw new Error("ASCII decimal supports characters from 0 to 127.");
    return ascii
      ? String(point)
      : "U+" + point.toString(16).toUpperCase().padStart(4, "0");
  }).join(" ");
}

export function transformEncoding(
  text: string,
  kind: string,
  decode: boolean,
  hexBytes = false,
) {
  if (!text.isWellFormed())
    throw new Error("The input contains an invalid Unicode character.");
  const base =
    kind === "base32" || kind === "base64" || kind === "base64url"
      ? kind
      : null;
  if (base || kind === "hex" || kind === "binary") {
    if (decode) {
      let bytes: Uint8Array;
      if (base) bytes = decodeBase(text, base);
      else if (kind === "hex") bytes = fromHex(text);
      else {
        const bits = text.replace(/\s/g, "");
        if (!/^(?:[01]{8})*$/.test(bits))
          throw new Error("Enter complete groups of eight binary digits.");
        bytes = Uint8Array.from(bits.match(/.{8}/g) ?? [], (byte) =>
          parseInt(byte, 2),
        );
      }
      return hexBytes ? toHex(bytes) : readUtf8(bytes);
    }
    const bytes = hexBytes ? fromHex(text) : utf8(text);
    if (base) return encodeBase(bytes, base);
    if (kind === "hex") return toHex(bytes);
    return Array.from(bytes, (byte) => byte.toString(2).padStart(8, "0")).join(
      " ",
    );
  }
  if (hexBytes)
    throw new Error(
      "Hex bytes are supported for Base64, Base64url, Base32, Hex, and Binary.",
    );
  switch (kind) {
    case "url":
      try {
        return decode ? decodeURIComponent(text) : encodeURIComponent(text);
      } catch {
        throw new Error("Enter valid percent-encoded UTF-8.");
      }
    case "html":
      return decode ? decodeHTMLStrict(text) : encodeHTML(text);
    case "ascii":
    case "unicode":
      return convertCodePoints(text, kind === "ascii", decode);
    case "rot13":
      return text.replace(/[a-z]/gi, (char) => {
        const offset = char < "a" ? 65 : 97;
        return String.fromCharCode(
          offset + ((char.charCodeAt(0) - offset + 13) % 26),
        );
      });
    case "defang":
      return decode
        ? text
            .replace(/\[\.\]/g, ".")
            .replace(/\[@\]/g, "@")
            .replace(/\bhxxp(s?):\/\//gi, (scheme) =>
              scheme.replace(/xx/i, (part) => (part === "XX" ? "TT" : "tt")),
            )
        : text
            .replace(/(?<!\[)\.(?!\])/g, "[.]")
            .replace(/(?<!\[)@(?!\])/g, "[@]")
            .replace(/\bhttp(s?):\/\//gi, (scheme) =>
              scheme.replace(/tt/i, (part) => (part === "TT" ? "XX" : "xx")),
            );
    default:
      throw new Error("Choose an encoding.");
  }
}
