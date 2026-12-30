import { z } from "zod";
import { parseAddress, parseBlock } from "@/lib/local/ip";
import { normalizeDomain, type RdapInput } from "./input";
import { LookupError, providerJson, unavailable } from "./transport";
import type { RdapResult, RegistrationRecord } from "./types";

const bootstrapFiles = {
  domain: "https://data.iana.org/rdap/dns.json",
  IPv4: "https://data.iana.org/rdap/ipv4.json",
  IPv6: "https://data.iana.org/rdap/ipv6.json",
};
const verisign = {
  name: "Verisign",
  url: "https://www1.verisign.com/legal-center/rdap-terms/",
};
const arin = {
  name: "ARIN",
  url: "https://www.arin.net/resources/registry/whois/tou/",
};
const approved = {
  "https://rdap.verisign.com/com/v1/": verisign,
  "https://rdap.verisign.com/net/v1/": verisign,
  "https://rdap.arin.net/registry/": arin,
};

const bootstrap = z.object({
  services: z
    .array(
      z.tuple([
        z.array(z.string().max(253)).max(2000),
        z.array(z.string().max(512)).max(16),
      ]),
    )
    .max(2000),
});
type RegistryServices = z.output<typeof bootstrap>["services"];

export function matchingServices(query: RdapInput, services: RegistryServices) {
  const address = query.kind === "ip" ? parseAddress(query.value) : undefined;
  let bestLength = -1;
  let candidates: string[] = [];
  for (const [keys, urls] of services) {
    for (const key of keys) {
      let length = -1;
      if (query.kind === "domain") {
        const suffix = key.toLowerCase();
        if (query.value === suffix || query.value.endsWith("." + suffix))
          length = suffix.length;
      } else if (address) {
        const block = parseBlock(key);
        if (
          block.width === address.width &&
          address.value >= block.start &&
          address.value <= block.end
        )
          length = block.prefix;
      }
      if (length > bestLength) {
        bestLength = length;
        candidates = urls;
      }
    }
  }
  return candidates;
}

const shortText = z.string().max(1024).nullish();
const rdap = z.object({
  objectClassName: z.enum(["domain", "ip network"]),
  handle: shortText,
  ldhName: shortText,
  unicodeName: shortText,
  startAddress: shortText,
  endAddress: shortText,
  ipVersion: shortText,
  name: shortText,
  type: shortText,
  country: shortText,
  status: z.array(z.string().max(256)).max(64).nullish(),
  events: z
    .array(
      z.object({
        eventAction: z.string().max(256),
        eventDate: z.iso.datetime({ offset: true }),
      }),
    )
    .max(128)
    .nullish(),
  nameservers: z
    .array(z.object({ ldhName: shortText, unicodeName: shortText }))
    .max(128)
    .nullish(),
  redacted: z.array(z.unknown()).optional(),
});

function invalidRecord() {
  return new LookupError(502, {
    code: "upstream_failure",
    message:
      "The registry returned an invalid or unrelated registration record.",
  });
}

function normalizeRecord(
  input: unknown,
  query: RdapInput,
): { record: RegistrationRecord; redacted: boolean } {
  const parsed = rdap.safeParse(input);
  if (!parsed.success) throw invalidRecord();
  const data = parsed.data;
  if (query.kind === "domain") {
    const name = data.ldhName ?? data.unicodeName;
    if (
      data.objectClassName !== "domain" ||
      (name && normalizeDomain(name) !== query.value)
    )
      throw invalidRecord();
  } else {
    if (data.objectClassName !== "ip network") throw invalidRecord();
    if (data.startAddress && data.endAddress) {
      try {
        const start = parseAddress(data.startAddress);
        const end = parseAddress(data.endAddress);
        const ip = parseAddress(query.value);
        if (
          ip.width !== start.width ||
          ip.width !== end.width ||
          ip.value < start.value ||
          ip.value > end.value
        )
          throw invalidRecord();
      } catch {
        throw invalidRecord();
      }
    }
  }
  const fields = (
    query.kind === "domain"
      ? [
          ["Registry handle", data.handle],
          ["Domain", data.ldhName ?? data.unicodeName],
        ]
      : [
          ["Registry handle", data.handle],
          ["Network name", data.name],
          ["Allocation type", data.type],
          ["First address", data.startAddress],
          ["Last address", data.endAddress],
          ["Registry country code", data.country],
        ]
  ).flatMap(([label, value]) => (value ? [{ label: label!, value }] : []));
  return {
    record: {
      fields,
      events: (data.events ?? []).map(({ eventAction, eventDate }) => ({
        action: eventAction,
        date: eventDate,
      })),
      statuses: data.status ?? [],
      nameservers: (data.nameservers ?? []).flatMap(
        ({ ldhName, unicodeName }) => {
          const name = ldhName ?? unicodeName;
          return name ? [name] : [];
        },
      ),
    },
    redacted: Boolean(data.redacted?.length),
  };
}

export async function lookupRegistration(
  query: RdapInput,
  signal: AbortSignal,
): Promise<RdapResult> {
  const bootstrapUrl =
    bootstrapFiles[query.kind === "domain" ? "domain" : query.family];
  const data = await providerJson(
    new URL(bootstrapUrl),
    "application/json",
    signal,
  );
  const parsed = bootstrap.safeParse(data.found ? data.body : null);
  if (!parsed.success)
    throw new LookupError(502, {
      code: "upstream_failure",
      message: "The IANA bootstrap registry returned an unexpected response.",
    });
  let candidates: string[];
  try {
    candidates = matchingServices(query, parsed.data.services);
  } catch {
    throw new LookupError(502, {
      code: "upstream_failure",
      message: "The IANA bootstrap registry contains invalid prefixes.",
    });
  }
  const base = candidates.find((url): url is keyof typeof approved =>
    Object.hasOwn(approved, url),
  );
  if (!base)
    throw unavailable(
      "This domain or IP belongs to a registry outside the reviewed Verisign and ARIN coverage.",
    );
  const response = await providerJson(
    new URL(query.kind + "/" + query.value, base),
    "application/rdap+json",
    signal,
    true,
  );
  const observedAt = new Date().toISOString();
  const result = response.found ? normalizeRecord(response.body, query) : null;
  return {
    status: "success",
    method: "provider",
    freshness: "observed",
    observedAt,
    sources: [
      { ...approved[base], observedAt, status: result ? "success" : "empty" },
      { name: "IANA RDAP bootstrap", url: bootstrapUrl },
    ],
    data: {
      kind: query.kind,
      query: query.value,
      record: result?.record ?? null,
    },
    warnings: result?.redacted
      ? ["The registry reports that some data was redacted."]
      : undefined,
  };
}
