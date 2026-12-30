import { z } from "zod";
import { normalizeDomain } from "./input";
import { queryResolver } from "./dns";
import { recordTypes, resolvers, type RecordType } from "./types";
import type { SecurityResult } from "@/lib/tools/security-results";
import type { Finding } from "@/lib/local/security-headers";
import { LookupError } from "./transport";

export const dnsSecurityInput = z.strictObject({
  mode: z.enum(["dns", "email"]),
  domain: z
    .string()
    .max(1024)
    .transform((value, context) => {
      const domain = normalizeDomain(value);
      if (
        domain?.includes(".") &&
        !domain.includes("_") &&
        !/(?:^|\.)(?:local|localhost|internal|test|invalid|example|onion)$/.test(
          domain,
        ) &&
        !/(?:^|\.)home\.arpa$/.test(domain)
      )
        return domain;
      context.addIssue({
        code: "custom",
        message: "Enter a public domain name.",
      });
      return z.NEVER;
    }),
  resolver: z.enum(["cloudflare", "google"]),
  selector: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)?$/)
    .optional(),
});

type Query = {
  rule: string;
  type: RecordType;
  prefix?: string;
  marker?: RegExp;
  action: string;
  limit: string;
};
const security: Query[] = [
  {
    rule: "Parent DS record",
    type: "DS",
    action: "Compare the registrar DS with your active signing keys.",
    limit: "A published DS alone does not establish a working DNSSEC chain.",
  },
  {
    rule: "Zone DNSKEY record",
    type: "DNSKEY",
    action:
      "Compare the active keys with the records expected by your DNS operator.",
    limit: "The resolver reports key records for the queried name.",
  },
  {
    rule: "CAA issuance policy",
    type: "CAA",
    action:
      "Review expected issuers and effective policy for the certificate name.",
    limit:
      "This checks direct resolver answers. The effective CAA search can use ancestor records.",
  },
  {
    rule: "Nameservers",
    type: "NS",
    action: "Compare the returned servers with your intended delegation.",
    limit:
      "This response does not reconcile parent delegation and child zone data.",
  },
];
const email: Query[] = [
  {
    rule: "MX",
    type: "MX",
    action: "Verify mail routing, including any explicit null MX.",
    limit: "MX data does not establish mail delivery or connectivity.",
  },
  {
    rule: "SPF",
    type: "TXT",
    marker: /^v=spf1(?:\s|$)/i,
    action: "Review the domain’s single SPF policy against its senders.",
    limit: "Includes and DNS lookup limits are not evaluated.",
  },
  {
    rule: "DMARC",
    type: "TXT",
    prefix: "_dmarc",
    marker: /^v=DMARC1(?:;|$)/i,
    action: "Review alignment, policy, and deployment coverage.",
    limit:
      "Checks the supplied domain directly. Organizational fallback and message alignment are not evaluated.",
  },
  {
    rule: "MTA-STS",
    type: "TXT",
    prefix: "_mta-sts",
    marker: /^v=STSv1(?:;|$)/i,
    action:
      "Review the policy file and MX coverage from your mail administration tools.",
    limit: "The HTTPS policy file is not fetched.",
  },
  {
    rule: "TLS reporting",
    type: "TXT",
    prefix: "_smtp._tls",
    marker: /^v=TLSRPTv1(?:;|$)/i,
    action: "Confirm TLS aggregate reports are received by your operator.",
    limit: "Report destinations are not contacted.",
  },
];

const textValue = (value: string) =>
  /^(?:"(?:[^"\\]|\\.)*"\s*)+$/.test(value)
    ? [...value.matchAll(/"((?:[^"\\]|\\.)*)"/g)]
        .map((match) => match[1])
        .join("")
    : value;

export async function reviewDnsSecurity(
  input: z.output<typeof dnsSecurityInput>,
  signal: AbortSignal,
): Promise<SecurityResult> {
  const queries = input.mode === "dns" ? security : [...email];
  if (input.mode === "email" && input.selector) {
    queries.push({
      rule: "DKIM for selected label",
      type: "TXT",
      prefix: input.selector + "._domainkey",
      marker: /^(?:v=DKIM1(?:;|$)|.*(?:^|;)\s*p\s*=)/is,
      action:
        "Compare this record with the selector in your own mail configuration.",
      limit:
        "Other selectors and live message signatures are outside this check.",
    });
  }
  const names = queries.map(({ prefix }) =>
    prefix ? prefix + "." + input.domain : input.domain,
  );
  if (names.some((name) => name.length > 253))
    throw new LookupError(400, {
      code: "invalid_input",
      message: "The domain and record labels exceed the DNS name limit.",
    });
  const observations = [];
  for (let i = 0; i < queries.length; i += 4) {
    observations.push(
      ...(await Promise.all(
        queries
          .slice(i, i + 4)
          .map(({ type }, position) =>
            queryResolver(
              { name: names[i + position], type, resolver: input.resolver },
              signal,
            ),
          ),
      )),
    );
  }
  if (observations.every(({ state }) => state === "failed")) {
    const failed = observations[0];
    if (failed.state === "failed")
      throw new LookupError(
        failed.error.code === "timeout"
          ? 504
          : failed.error.code === "rate_limited"
            ? 429
            : 502,
        failed.error,
      );
  }
  const findings: Finding[] = [];
  const rows: string[][] = [];
  observations.forEach((observation, index) => {
    const { rule, marker, action, limit } = queries[index];
    if (observation.state === "failed" || observation.state === "truncated") {
      findings.push({
        rule,
        status: "Uncertain",
        evidence:
          observation.state === "failed"
            ? observation.error.message
            : "The resolver marked this response as truncated.",
        action,
        limit,
      });
      return;
    }
    const matching = observation.records.filter(
      (record) =>
        record.type === recordTypes[observation.query.type] &&
        (!marker || marker.test(textValue(record.value))),
    );
    const count = matching.length;
    const dnssecFlag =
      input.mode === "dns"
        ? " · Resolver AD " +
          (observation.flags.authenticated === undefined
            ? "unspecified"
            : observation.flags.authenticated
              ? "set"
              : "clear")
        : "";
    findings.push({
      rule,
      action,
      limit,
      status:
        count > 1 &&
        [
          "SPF",
          "DMARC",
          "MTA-STS",
          "TLS reporting",
          "DKIM for selected label",
        ].includes(rule)
          ? "Warning"
          : count
            ? "Observed"
            : "Missing",
      evidence:
        observation.query.name +
        " · " +
        observation.responseCode +
        " · " +
        count +
        " matching " +
        observation.query.type +
        " record(s)" +
        dnssecFlag,
    });
    for (const record of matching.slice(0, 12))
      rows.push([
        rule,
        String(record.ttl),
        record.value.replace(/[\p{Cc}\p{Cf}]/gu, "�").slice(0, 1400),
      ]);
  });
  if (input.mode === "email" && !input.selector)
    findings.push({
      rule: "DKIM selector coverage",
      status: "Uncertain",
      evidence: "No selector was supplied, so no DKIM query ran.",
      action: "Enter a selector from a message or your mail configuration.",
      limit: "DNS does not enumerate all selectors.",
    });
  const observedAt = new Date().toISOString();
  return {
    method: "provider",
    freshness: "observed",
    observedAt,
    status: observations.some(
      ({ state }) => state === "failed" || state === "truncated",
    )
      ? "partial"
      : "success",
    sources: [{ ...resolvers[input.resolver], observedAt }],
    warnings: [
      "Record values show up to 12 entries per check and 1,400 characters per entry.",
    ],
    data: {
      findings,
      links: [
        {
          label: resolvers[input.resolver].name + " DNS API documentation",
          url: resolvers[input.resolver].url,
        },
      ],
      table: rows.length
        ? { headers: ["Check", "TTL (s)", "Returned data"], rows }
        : undefined,
    },
  };
}
