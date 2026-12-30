import { toUnicode } from "punycode/";
import type { Finding } from "./security-headers";

const displayHost = (value: string) =>
  value.replaceAll(".", "[.]").replace(/[\p{C}\p{Z}]/gu, "�");

export function inspectUrl(input: string) {
  const text = input.trim();
  if (!text || text.length > 8192)
    throw new Error("Paste a URL or up to 8,192 characters containing a URL.");
  const embedded = /https?:\/\/[^\s<>"']+/i.exec(text)?.[0];
  const raw = /^[a-z][a-z\d+.-]*:\S+$/i.test(text) ? text : embedded;
  if (!raw) throw new Error("Include an absolute URL with a scheme.");
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("The first URL could not be parsed.");
  }
  const ascii = url.hostname;
  let unicode = ascii;
  try {
    unicode = toUnicode(ascii);
  } catch {
    // A label can look like Punycode without being decodable.
  }
  const notes: Finding[] = [];
  const note = (
    rule: string,
    condition: boolean,
    evidence: string,
    action: string,
  ) => {
    if (condition)
      notes.push({
        rule,
        status: "Warning",
        evidence,
        action,
        limit: "This offline check sees URL syntax only.",
      });
  };
  note(
    "Embedded account details",
    Boolean(url.username || url.password || /\/\/[^/]*@/.test(raw)),
    "The URL contains a user-information delimiter or credentials. Values are withheld.",
    "Confirm the intended hostname without relying on the prefix.",
  );
  note(
    "Internationalized hostname",
    ascii !== unicode || /(?:^|\.)xn--/i.test(ascii),
    "The host contains an internationalized label.",
    "Verify each label against the expected official hostname.",
  );
  note(
    "Unusual URL formatting",
    /[\\\p{C}]/u.test(raw) ||
      raw !== text ||
      /:\/\/[^/]*%/.test(raw) ||
      !/^https?:\/\//i.test(raw) ||
      Boolean(url.port),
    "A nonstandard delimiter, scheme, port, encoding, or surrounding text was detected.",
    "Verify the source and read the parsed scheme, port, and host.",
  );
  note(
    "Plain HTTP",
    url.protocol === "http:",
    "The URL uses HTTP.",
    "Use the expected HTTPS address when the service provides one.",
  );
  return {
    facts: [
      ["Scheme", url.protocol.slice(0, -1)],
      ["ASCII hostname", displayHost(ascii) || "None"],
      ["Unicode hostname", displayHost(unicode) || "None"],
      ["Port", url.port || "Scheme default or unspecified"],
      [
        "Path",
        url.pathname && url.pathname !== "/"
          ? "Non-root path withheld"
          : "Root or absent",
      ],
      [
        "Query and fragment",
        [url.search && "query", url.hash && "fragment"]
          .filter(Boolean)
          .join(" and ") || "Absent",
      ],
    ] as const,
    findings: notes,
    warnings: [
      "The parser does not open the URL. Reputation, content, and destination ownership remain unknown.",
    ],
  };
}
