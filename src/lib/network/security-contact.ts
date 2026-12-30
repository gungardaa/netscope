import type { SecurityData } from "@/lib/tools/security-results";

const date = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/i;
const uri = (value: string) => {
  if (value.length > 500 || /[\p{Cc}\p{Cf}\s\\]/u.test(value)) return undefined;
  try {
    const parsed = new URL(value);
    if (
      parsed.protocol === "https:" &&
      parsed.hostname &&
      !parsed.username &&
      !parsed.password
    )
      return parsed;
    if (
      parsed.protocol === "mailto:" &&
      /^[^?@]+@[^?@]+$/.test(parsed.pathname)
    )
      return parsed;
    if (parsed.protocol === "tel:" && /^\+?[\d().-]+$/.test(parsed.pathname))
      return parsed;
  } catch {
    // This declaration did not contain a supported URI.
  }
  return undefined;
};

function contactText(value: URL) {
  if (value.protocol === "mailto:" || value.protocol === "tel:")
    return value.protocol + value.pathname;
  return "https://" + value.host + value.pathname;
}

export function parseSecurityContact(
  text: string,
  url: string,
  now = Date.now(),
): SecurityData {
  if (
    text.length > 32768 ||
    /\r(?!\n)|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(text)
  )
    throw new Error("Invalid security.txt text");
  const values = new Map<string, string[]>();
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim() || line.trimStart().startsWith("#")) continue;
    const match = /^([a-z][a-z0-9-]*):[ \t]*(.*)$/i.exec(line);
    if (!match) continue;
    const key = match[1].toLowerCase();
    const entries = values.get(key) ?? [];
    entries.push(match[2].trim());
    values.set(key, entries);
  }
  const contacts = values.get("contact") ?? [];
  const contactUris = contacts.flatMap((value) => {
    const parsed = uri(value);
    return parsed ? [contactText(parsed)] : [];
  });
  const expiry = values.get("expires") ?? [];
  const expires =
    expiry.length === 1 && date.test(expiry[0]) ? Date.parse(expiry[0]) : NaN;
  const canonical = values.get("canonical") ?? [];
  const canonicalMatches = canonical.some((value) => uri(value)?.href === url);
  const policies = (values.get("policy") ?? []).flatMap((value) => {
    const parsed = uri(value);
    return parsed?.protocol === "https:" ? [contactText(parsed)] : [];
  });
  const limit =
    "The document is an observation from the approved HTTPS endpoint. Signature validity and linked documents are outside this check.";
  return {
    facts: [
      ["Contacts", contactUris.slice(0, 8).join(" · ") || "Unavailable"],
      [
        "Expires in UTC",
        Number.isFinite(expires)
          ? new Date(expires).toISOString()
          : "Unavailable",
      ],
      ["Disclosure policy", policies.slice(0, 4).join(" · ") || "Unavailable"],
    ],
    findings: [
      {
        rule: "Contact declaration",
        status: contactUris.length
          ? "Observed"
          : contacts.length
            ? "Uncertain"
            : "Missing",
        evidence:
          contactUris.length +
          " supported contact URI(s). The first eight are shown without query strings or fragments.",
        action: "Provide at least one maintained contact for security reports.",
        limit,
      },
      {
        rule: "Document freshness",
        status: !expiry.length
          ? "Missing"
          : !Number.isFinite(expires)
            ? "Uncertain"
            : expires <= now
              ? "Warning"
              : "Observed",
        evidence: !expiry.length
          ? "Expires is absent."
          : !Number.isFinite(expires)
            ? "Expected one valid timestamp."
            : expires <= now
              ? "The document is expired."
              : "The stated expiry has not passed.",
        action:
          "Publish a valid UTC expiry and refresh the document before it passes.",
        limit,
      },
      {
        rule: "Canonical URL declaration",
        status: !canonical.length
          ? "Missing"
          : canonicalMatches
            ? "Observed"
            : "Warning",
        evidence: !canonical.length
          ? "This optional field is absent."
          : canonicalMatches
            ? "A Canonical entry matches the requested URL."
            : "None of the Canonical entries match the exact retrieval URL.",
        action:
          "If you declare Canonical, include the exact HTTPS retrieval URL.",
        limit,
      },
    ],
  };
}
