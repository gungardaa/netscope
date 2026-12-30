import type { LocalOutput } from "@/components/local-workspace";
import { transformEncoding } from "../encoding";
import { formatJson } from "../json";
import { parseAddress } from "../ip";
import { offsetLabel } from "./bytes";
import { stepChoices, type PipelineStep } from "./jobs";

const urls = /https?:\/\/[^\s<>"'()\[\]{}]{1,2048}/gi;
const emails =
  /[a-z\d][a-z\d._%+-]{0,63}@(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,63}\b/gi;
const domains = /\b(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,63}\b/gi;
const addressCandidates = /[a-f\d.:]{3,45}/gi;
const hashes =
  /\b(?:[a-f\d]{128}|[a-f\d]{96}|[a-f\d]{64}|[a-f\d]{40}|[a-f\d]{32})\b/gi;
const defang = (text: string) => transformEncoding(text, "defang", false);

export function urlOrigin(value: string) {
  try {
    const url = new URL(value);
    return url.protocol === "http:" || url.protocol === "https:"
      ? url.origin
      : undefined;
  } catch {
    return undefined;
  }
}

export function safeText(input: string) {
  return input.replace(/[\p{Cc}\p{Cf}]/gu, " ");
}

export function redactText(input: string) {
  return safeText(input)
    .replace(urls, (value) => urlOrigin(value) ?? "[URL withheld]")
    .replace(
      /\b(?:proxy-authorization|authorization|set-cookie|cookie)\s*[:=]\s*.*/gi,
      "[Sensitive header withheld]",
    )
    .replace(
      /(["']?\b(?:password|passwd|secret|token|api[_-]?key|session(?:id)?)\b["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&}]+)/gi,
      "$1[withheld]",
    )
    .replace(/\?[^\s"'<>]*/g, "?[withheld]");
}

export function extractStrings(bytes: Uint8Array, min: number): LocalOutput {
  const strings: string[][] = [];
  const indicators: string[][] = [];
  const seen = new Set<string>();
  const decoder = new TextDecoder("ascii");
  let total = 0;
  let long = 0;
  for (let first = 0, next = 0; first < bytes.length; first = next + 1) {
    next = first;
    while (next < bytes.length && bytes[next] >= 32 && bytes[next] < 127)
      next++;
    const length = next - first;
    if (length < min) continue;
    total++;
    if (length > 8192) long++;
    if (strings.length >= 160 && indicators.length >= 160) continue;
    const text = decoder.decode(
      bytes.subarray(first, Math.min(next, first + 8192)),
    );
    if (strings.length < 160)
      strings.push([
        offsetLabel(first),
        String(length),
        defang(redactText(text.slice(0, 360))),
      ]);
    const occupied: { start: number; end: number }[] = [];
    function accept(type: string, value: string, match: RegExpMatchArray) {
      const start = match.index ?? 0;
      if (
        indicators.length >= 160 ||
        occupied.some((range) => start >= range.start && start < range.end)
      )
        return;
      occupied.push({ start, end: start + match[0].length });
      const key = type + "\t" + value.toLowerCase();
      if (seen.has(key)) return;
      seen.add(key);
      indicators.push([
        type,
        type === "Hexadecimal hash-shaped value" ? value : defang(value),
        offsetLabel(first + start),
      ]);
    }
    for (const match of text.matchAll(urls)) {
      const origin = urlOrigin(match[0]);
      if (origin) accept("URL origin", origin, match);
    }
    for (const match of text.matchAll(emails)) accept("Email", match[0], match);
    for (const match of text.matchAll(addressCandidates)) {
      const token = match[0];
      if (!token.includes(".") && !token.includes(":")) continue;
      const index = match.index ?? 0;
      if (
        /[a-z\d_]/i.test(text[index - 1] ?? "") ||
        /[a-z\d_]/i.test(text[index + token.length] ?? "")
      )
        continue;
      const trimmed = token.replace(/[.\-]+$/, "");
      try {
        const { width } = parseAddress(trimmed);
        accept(width === 32 ? "IPv4 address" : "IPv6 address", trimmed, match);
      } catch {
        // Non-address text can contain the same characters.
      }
    }
    for (const match of text.matchAll(domains))
      accept("Domain-shaped value", match[0], match);
    for (const match of text.matchAll(hashes))
      accept("Hexadecimal hash-shaped value", match[0], match);
  }
  return {
    facts: [
      ["Printable ASCII runs", String(total)],
      ["Distinct indicators shown", String(indicators.length)],
    ],
    tables: [
      {
        title: "Indicators",
        headers: ["Type", "Defanged value", "First byte offset"],
        rows: indicators,
      },
      {
        title: "Printable strings",
        headers: ["Byte offset", "Bytes", "Preview"],
        rows: strings,
      },
    ],
    warnings: [
      "Checks printable ASCII runs. Indicator shapes alone do not establish malicious activity.",
      "Shows up to 160 rows per table. URL indicators show origins. Text previews withhold recognized secret fields.",
      ...(long
        ? [
            "Indicator detection reads the first 8 KiB of an individual long string.",
          ]
        : []),
    ],
  };
}

const clip = (value: string, length: number) =>
  value.length > length ? value.slice(0, length) + "…" : value;

export function testRegex(
  pattern: string,
  flags: string,
  text: string,
): LocalOutput {
  let regex: RegExp;
  try {
    regex = new RegExp(pattern, flags);
  } catch {
    throw new Error(
      "The pattern or flags are invalid. Use JavaScript regular expression syntax.",
    );
  }
  const rows: string[][] = [];
  const limit = 150;
  let match: RegExpExecArray | null;
  while (rows.length < limit && (match = regex.exec(text))) {
    const groups = match
      .slice(1, 9)
      .map(
        (value, index) =>
          index +
          1 +
          " · " +
          (value === undefined ? "Unmatched" : clip(value, 80)),
      );
    if (match.length > 9) groups.push("Additional groups withheld");
    if (match.groups) {
      const names = Object.entries(match.groups).slice(0, 8);
      groups.push(
        ...names.map(
          ([name, value]) =>
            name +
            " · " +
            (value === undefined ? "Unmatched" : clip(value, 80)),
        ),
      );
    }
    rows.push([
      String(match.index),
      String(match.index + match[0].length),
      clip(match[0], 360) || "(empty)",
      groups.join("\n") || "None",
    ]);
    if (!regex.global && !regex.sticky) break;
    if (!match[0]) {
      const codePoint = text.codePointAt(regex.lastIndex);
      regex.lastIndex +=
        codePoint !== undefined &&
        codePoint > 0xffff &&
        (regex.unicode || regex.unicodeSets)
          ? 2
          : 1;
    }
  }
  return {
    facts: [
      ["Matches shown", String(rows.length)],
      ["Flags", regex.flags || "None"],
    ],
    tables: [
      {
        title: "Matches and captures",
        headers: ["Start", "End exclusive", "Match", "Captures"],
        rows,
      },
    ],
    warnings: [
      "Positions are zero-based JavaScript string offsets in UTF-16 code units.",
      ...(rows.length === limit
        ? ["The view stops after the first 150 matches."]
        : []),
    ],
  };
}

const stepLabels = new Map<string, string>(stepChoices);
const inverse: Partial<Record<PipelineStep, PipelineStep>> = {
  "base64-encode": "base64-decode",
  "base64-decode": "base64-encode",
  "hex-encode": "hex-decode",
  "hex-decode": "hex-encode",
  "url-encode": "url-decode",
  "url-decode": "url-encode",
  defang: "refang",
  refang: "defang",
};

function transform(value: string, step: PipelineStep) {
  switch (step) {
    case "trim":
      return value.trim();
    case "lowercase":
      return value.toLowerCase();
    case "uppercase":
      return value.toUpperCase();
    case "json-format":
      return formatJson(value);
    case "json-minify":
      return formatJson(value, true);
    case "defang":
      return defang(value);
    case "refang":
      return transformEncoding(value, "defang", true);
    default: {
      const [kind, direction] = step.split("-");
      return transformEncoding(value, kind, direction === "decode");
    }
  }
}

export function runPipeline(text: string, steps: PipelineStep[]): LocalOutput {
  if (!steps.length) throw new Error("Select at least one transform.");
  let value = text;
  const rows: string[][] = [];
  for (const [index, step] of steps.entries()) {
    const label = stepLabels.get(step)!;
    try {
      value = transform(value, step);
    } catch (error) {
      throw new Error(
        "Step " +
          (index + 1) +
          " · " +
          label +
          ". " +
          (error instanceof Error ? error.message : "The transform failed."),
      );
    }
    if (value.length > 250000)
      throw new Error("Step " + (index + 1) + " exceeded 250,000 characters.");
    const reverse = inverse[step];
    rows.push([
      String(index + 1),
      label,
      clip(value, 180) || "(empty)",
      String(value.length),
      reverse ? stepLabels.get(reverse)! : "None",
    ]);
  }
  return {
    tables: [
      {
        title: "Transform steps",
        headers: [
          "Step",
          "Transform",
          "Output preview",
          "Characters",
          "Corresponding transform",
        ],
        rows,
      },
    ],
    text: value,
    warnings: [
      "Encoding pairs operate on text. A corresponding transform may normalize the representation of your input.",
    ],
  };
}
