import { decodeBase, readUtf8, toHex } from "./encoding";
import { formatJson } from "./json";

export const passwordGroups = {
  lower: "abcdefghijklmnopqrstuvwxyz",
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digits: "0123456789",
  symbols: "!@#$%^&*()-_=+[]{}:,.?",
};

export function generatePassword(
  length: number,
  groups: (keyof typeof passwordGroups)[],
) {
  if (!Number.isInteger(length) || length < 1 || length > 128)
    throw new Error("Enter a length from 1 to 128.");
  if (!groups.length) throw new Error("Choose at least one character group.");
  if (new Set(groups).size > length)
    throw new Error("Use at least one character per selected group.");
  const chosen = [...new Set(groups)].map((group) => passwordGroups[group]);
  const alphabet = chosen.join("");
  const limit = 256 - (256 % alphabet.length);
  let password: string;
  do {
    password = "";
    const random = new Uint8Array(length * 2);
    while (password.length < length) {
      crypto.getRandomValues(random);
      for (const byte of random) {
        if (byte < limit) password += alphabet[byte % alphabet.length];
        if (password.length === length) break;
      }
    }
  } while (
    !chosen.every((group) =>
      Array.from(password).some((character) => group.includes(character)),
    )
  );
  return password;
}

export function guidePassword(password: string) {
  if (!password) throw new Error("Enter a password to review.");
  const length = Array.from(password).length;
  const warnings: string[] = [];
  if (length < 15)
    warnings.push(
      "Consider a longer password or a passphrase with several unrelated words.",
    );
  if (
    /^(?:password|qwerty|letmein|welcome|admin|iloveyou|123456)(?:\d|[!?.])*$/i.test(
      password,
    )
  ) {
    warnings.push("This resembles a commonly used password.");
  }
  if (/^(.{1,6})\1+$/su.test(password))
    warnings.push("The whole password is made of a repeating pattern.");
  if (/(?:abcd|qwer|asdf|1234|9876)/i.test(password))
    warnings.push("This contains a short predictable sequence.");
  return { length, warnings };
}

export async function hashBytes(
  bytes: ArrayBuffer | Uint8Array<ArrayBuffer>,
  algorithm: string,
) {
  if (
    algorithm !== "SHA-256" &&
    algorithm !== "SHA-384" &&
    algorithm !== "SHA-512"
  ) {
    throw new Error("Choose SHA-256, SHA-384, or SHA-512.");
  }
  if (!globalThis.crypto?.subtle)
    throw new Error("Hashing requires HTTPS or a localhost connection.");
  return toHex(new Uint8Array(await crypto.subtle.digest(algorithm, bytes)));
}

function jwtObject(part: string, label: string) {
  try {
    const raw = readUtf8(decodeBase(part, "base64url"));
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed))
      throw new Error();
    return { raw: formatJson(raw), claims: parsed as Record<string, unknown> };
  } catch {
    throw new Error(
      "The JWT " + label + " must contain a Base64url-encoded JSON object.",
    );
  }
}

export function decodeJwt(token: string) {
  const parts = token.trim().split(".");
  if (parts.length === 5)
    throw new Error(
      "This token is encrypted. The decoder supports three-part compact JWTs.",
    );
  if (
    parts.length !== 3 ||
    !parts[0] ||
    !parts[1] ||
    parts.some((part) => !/^[A-Za-z0-9_-]*$/.test(part))
  ) {
    throw new Error("Enter a compact JWT with three Base64url segments.");
  }
  const header = jwtObject(parts[0], "header");
  const payload = jwtObject(parts[1], "payload");
  if (parts[2]) decodeBase(parts[2], "base64url");
  const timestamps: [string, string][] = [];
  for (const [claim, label] of [
    ["iat", "Issued at"],
    ["nbf", "Not before"],
    ["exp", "Expires at"],
  ]) {
    const value = payload.claims[claim];
    if (value === undefined) continue;
    const date = new Date(typeof value === "number" ? value * 1000 : NaN);
    timestamps.push([
      label,
      Number.isNaN(date.getTime()) ? "Invalid NumericDate" : date.toISOString(),
    ]);
  }
  return {
    header: header.raw,
    payload: payload.raw,
    timestamps,
    hasSignature: parts[2].length > 0,
  };
}

const uuidVersions: Record<string, string> = {
  "1": "1 · time-based",
  "2": "2 · DCE Security",
  "3": "3 · name-based (MD5)",
  "4": "4 · random",
  "5": "5 · name-based (SHA-1)",
  "6": "6 · reordered time",
  "7": "7 · Unix time",
  "8": "8 · custom",
};
export function inspectUuid(input: string) {
  const uuid = input.trim().toLowerCase();
  if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(uuid)) {
    throw new Error("Enter a UUID in the 8-4-4-4-12 hexadecimal format.");
  }
  if (uuid === "00000000-0000-0000-0000-000000000000")
    return { uuid, variant: "Nil UUID", version: "Not applicable" };
  if (uuid === "ffffffff-ffff-ffff-ffff-ffffffffffff")
    return { uuid, variant: "Max UUID", version: "Not applicable" };
  const variantBits = parseInt(uuid[19], 16);
  if (variantBits >= 8 && variantBits < 12) {
    return {
      uuid,
      variant: "RFC 9562",
      version: uuidVersions[uuid[14]] ?? "Reserved or unknown",
    };
  }
  return {
    uuid,
    variant:
      variantBits < 8 ? "NCS" : variantBits < 14 ? "Microsoft" : "Reserved",
    version: "Not applicable",
  };
}
