import { z } from "zod";
import {
  ecosystems,
  type SecurityData,
  type SecurityResult,
} from "@/lib/tools/security-results";
import type { ResultSource } from "@/lib/tools/results";
import { LookupError, providerJson } from "./transport";

const cve = z
  .string()
  .trim()
  .toUpperCase()
  .regex(/^CVE-\d{4}-\d{4,12}$/);
const version = z
  .string()
  .trim()
  .max(128)
  .regex(/^(?!.*(?:\*|\+latest$))[a-zA-Z0-9][a-zA-Z0-9._+!~-]*$/)
  .refine((value) => /\d/.test(value) && !/^[vx]?\d+(?:\.x)+$/i.test(value));
export const advisoryInput = z.discriminatedUnion("mode", [
  z.strictObject({
    mode: z.literal("package"),
    ecosystem: z.enum(ecosystems),
    name: z
      .string()
      .trim()
      .max(220)
      .regex(/^@?[a-z0-9][a-z0-9+._/:@-]*$/i),
    version,
  }),
  z.strictObject({ mode: z.literal("cve"), cve }),
  z.strictObject({ mode: z.literal("priority"), cve }),
]);

const osv = {
  name: "OSV",
  url: "https://google.github.io/osv.dev/post-v1-query/",
  endpoint: "https://api.osv.dev/v1/query",
};
const nvd = {
  name: "NIST National Vulnerability Database",
  url: "https://nvd.nist.gov/developers/vulnerabilities",
  endpoint: "https://services.nvd.nist.gov/rest/json/cves/2.0",
};
const kev = {
  name: "CISA Known Exploited Vulnerabilities",
  url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
  endpoint:
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
};
const epss = {
  name: "FIRST EPSS",
  url: "https://www.first.org/epss/",
  endpoint: "https://api.first.org/data/v1/epss",
};
const short = z.string().max(512);
const date = z
  .string()
  .regex(/^\d{4}-\d\d-\d\d(?:T[\d:.+-]+Z?)?$/)
  .max(42);
const osvRecord = z.object({
  id: z
    .string()
    .regex(/^[a-z0-9][a-z0-9._-]*$/i)
    .max(100),
  modified: date.optional(),
  withdrawn: date.optional(),
  summary: short.optional().catch(undefined),
  affected: z
    .array(
      z.object({
        package: z.object({ ecosystem: short, name: short }).optional(),
        ranges: z
          .array(
            z.object({
              type: short,
              events: z
                .array(
                  z.object({
                    fixed: short.optional(),
                    introduced: short.optional(),
                    last_affected: short.optional(),
                    limit: short.optional(),
                  }),
                )
                .max(512),
            }),
          )
          .max(100)
          .optional(),
        versions: z.array(short).max(5000).optional(),
      }),
    )
    .max(200)
    .optional(),
});
const osvResponse = z.strictObject({
  vulns: z.array(osvRecord).max(1000).default([]),
  next_page_token: short.optional(),
});
const description = z.object({ lang: short, value: z.string().max(12000) });
const cvss = z
  .array(
    z.object({
      source: short.optional(),
      type: short.optional(),
      cvssData: z.object({
        version: short,
        baseScore: z.number().min(0).max(10),
        baseSeverity: short.optional(),
      }),
    }),
  )
  .max(24);
const nvdRecord = z.object({
  id: cve,
  published: date.optional(),
  lastModified: date.optional(),
  vulnStatus: short.optional(),
  descriptions: z.array(description).max(30).optional(),
  references: z
    .array(
      z.object({ url: z.string().max(2048), tags: z.array(short).optional() }),
    )
    .max(1000)
    .optional(),
  metrics: z
    .object({
      cvssMetricV40: cvss.optional(),
      cvssMetricV31: cvss.optional(),
      cvssMetricV30: cvss.optional(),
      cvssMetricV2: cvss.optional(),
    })
    .optional(),
});
const nvdResponse = z.object({
  vulnerabilities: z.array(z.object({ cve: nvdRecord })).max(1),
});
const kevResponse = z.object({
  dateReleased: date,
  count: z.number().int().min(1).max(10000),
  vulnerabilities: z
    .array(z.object({ cveID: cve, dateAdded: date }))
    .max(10000),
});
const fraction = z.string().regex(/^(?:0(?:\.\d{1,12})?|1(?:\.0{1,12})?)$/);
const epssResponse = z.object({
  status: z.literal("OK"),
  data: z
    .array(z.object({ cve, epss: fraction, percentile: fraction, date }))
    .max(1),
});

function parse<T>(schema: z.ZodType<T>, input: unknown): T {
  const parsed = schema.safeParse(input);
  if (!parsed.success)
    throw new LookupError(502, {
      code: "upstream_failure",
      message: "The source returned an unexpected advisory response.",
    });
  return parsed.data;
}

function source(
  provider: { name: string; url: string },
  status: ResultSource["status"],
  observedAt: string,
): ResultSource {
  return { name: provider.name, url: provider.url, observedAt, status };
}

function completed(
  data: SecurityData,
  sources: ResultSource[],
  warnings?: string[],
  partial = false,
): SecurityResult {
  return {
    method: "provider",
    freshness: "observed",
    status: partial ? "partial" : "success",
    observedAt: new Date().toISOString(),
    data,
    sources,
    warnings,
  };
}

function clean(value: string, limit = 1000) {
  return value.replace(/[\p{Cc}\p{Cf}]/gu, " ").slice(0, limit);
}

async function packageAdvisories(
  input: Extract<z.output<typeof advisoryInput>, { mode: "package" }>,
  signal: AbortSignal,
) {
  const result = await providerJson(
    new URL(osv.endpoint),
    "application/json",
    signal,
    false,
    {
      jsonBody: {
        package: { name: input.name, ecosystem: input.ecosystem },
        version: input.version,
      },
      maxBytes: 768 * 1024,
    },
  );
  const body = parse(osvResponse, result.found ? result.body : null);
  const active = body.vulns.filter((entry) => !entry.withdrawn);
  const visible = active.slice(0, 30);
  const incomplete =
    Boolean(body.next_page_token) || active.length > visible.length;
  const rows = visible.map((advisory) => {
    const matching =
      advisory.affected?.filter(
        ({ package: pkg }) =>
          pkg?.name === input.name && pkg.ecosystem === input.ecosystem,
      ) ?? [];
    const ranges = matching.flatMap((item) => item.ranges ?? []);
    const affected = ranges
      .flatMap((range) =>
        range.events.map((event) =>
          event.introduced
            ? "From " + clean(event.introduced, 80)
            : event.last_affected
              ? "Through " + clean(event.last_affected, 80)
              : event.limit
                ? "Before " + clean(event.limit, 80)
                : event.fixed
                  ? "Fixed at " + clean(event.fixed, 80)
                  : "",
        ),
      )
      .filter(Boolean);
    const versions = matching.flatMap((item) => item.versions ?? []);
    const fixes = ranges.flatMap((range) =>
      range.events.flatMap(({ fixed }) => (fixed ? [clean(fixed, 80)] : [])),
    );
    return [
      advisory.id,
      advisory.summary ? clean(advisory.summary, 350) : "Summary unavailable",
      [...affected, ...versions.slice(0, 3).map((value) => clean(value, 80))]
        .slice(0, 6)
        .join(" · ") || "Unavailable",
      [...new Set(fixes)].slice(0, 5).join(", ") || "Unavailable",
    ];
  });
  return completed(
    {
      facts: [
        ["Package", input.name],
        ["Exact version", input.version],
        ["Active matches in response", String(active.length)],
      ],
      table: rows.length
        ? {
            headers: [
              "Advisory",
              "Summary",
              "Affected range or versions",
              "Fixed versions reported",
            ],
            rows,
          }
        : undefined,
      links: visible.map(({ id }) => ({
        label: id,
        url: "https://osv.dev/vulnerability/" + encodeURIComponent(id),
      })),
    },
    [
      source(
        osv,
        active.length ? "success" : "empty",
        new Date().toISOString(),
      ),
    ],
    [
      incomplete
        ? "Results are limited to the first bounded response and 30 active matches."
        : active.length
          ? "Check the advisory for the relevant release branch before selecting an update."
          : "OSV returned no active matching advisory for these package coordinates.",
      "Advisories describe published information for the queried version. Confirm applicability to your own deployment.",
    ],
    incomplete,
  );
}

const nvdAttribution =
  "This product uses data from the NVD API but is not endorsed or certified by the NVD.";
let nvdAttempts: number[] = [];
async function lookupCve(id: string, signal: AbortSignal) {
  const now = Date.now();
  nvdAttempts = nvdAttempts.filter((time) => time > now - 30000);
  if (nvdAttempts.length >= 5)
    throw new LookupError(429, {
      code: "rate_limited",
      message: "The keyless NVD lookup budget was reached.",
      retryAfterSeconds: Math.ceil((nvdAttempts[0] + 30000 - now) / 1000),
    });
  const url = new URL(nvd.endpoint);
  url.searchParams.set("cveId", id);
  nvdAttempts.push(now);
  const result = await providerJson(url, "application/json", signal, true);
  const item = result.found
    ? parse(nvdResponse, result.body).vulnerabilities[0]?.cve
    : undefined;
  if (item && item.id !== id)
    throw new LookupError(502, {
      code: "upstream_failure",
      message: "NVD returned a different CVE.",
    });
  const anchor = {
    label: "NVD advisory and references",
    url: "https://nvd.nist.gov/vuln/detail/" + id,
  };
  if (!item)
    return completed(
      {
        facts: [
          ["CVE", id],
          ["NVD record", "No matching record returned"],
        ],
      },
      [source(nvd, "empty", new Date().toISOString())],
      [nvdAttribution],
    );
  const metrics = item.metrics;
  const cvss =
    [
      metrics?.cvssMetricV40,
      metrics?.cvssMetricV31,
      metrics?.cvssMetricV30,
      metrics?.cvssMetricV2,
    ]
      .flatMap((entries) => entries ?? [])
      .find((entry) => entry.type === "Primary") ??
    [
      metrics?.cvssMetricV40,
      metrics?.cvssMetricV31,
      metrics?.cvssMetricV30,
      metrics?.cvssMetricV2,
    ].flatMap((entries) => entries ?? [])[0];
  const referenceCount = (item.references ?? []).filter(({ tags }) =>
    tags?.some(
      (tag) =>
        tag === "Patch" || tag === "Vendor Advisory" || tag === "Mitigation",
    ),
  ).length;
  return completed(
    {
      facts: [
        ["CVE", id],
        ["NVD status", item.vulnStatus ?? "Unavailable"],
        [
          "Published",
          item.published
            ? item.published + (item.published.endsWith("Z") ? "" : " UTC")
            : "Unavailable",
        ],
        [
          "CVSS base score",
          cvss
            ? cvss.cvssData.baseScore +
              " / 10 · CVSS " +
              cvss.cvssData.version +
              (cvss.cvssData.baseSeverity
                ? " · " + cvss.cvssData.baseSeverity
                : "")
            : "Unavailable",
        ],
        ["CVSS source", cvss?.source ?? "Unavailable"],
        [
          "Summary",
          clean(
            item.descriptions?.find(({ lang }) => lang === "en")?.value ??
              "English summary unavailable.",
          ),
        ],
        [
          "Patch, mitigation, or vendor advisory references",
          String(referenceCount),
        ],
      ],
      links: [anchor],
    },
    [source(nvd, "success", new Date().toISOString())],
    [
      "Use the vendor’s advisory to confirm affected platforms, supported updates, and deployment-specific mitigations.",
      nvdAttribution,
    ],
  );
}

let cachedKev: { body: z.output<typeof kevResponse>; at: number } | undefined;
async function findKev(id: string, signal: AbortSignal) {
  const previous = cachedKev;
  if (!cachedKev || Date.now() - cachedKev.at > 15 * 60 * 1000) {
    const result = await providerJson(
      new URL(kev.endpoint),
      "application/json",
      signal,
      false,
      { maxBytes: 3 * 1024 * 1024, allowPlainJson: true },
    );
    const body = parse(kevResponse, result.found ? result.body : null);
    if (body.count !== body.vulnerabilities.length)
      throw new LookupError(502, {
        code: "upstream_failure",
        message: "The CISA catalog was incomplete.",
      });
    cachedKev = { body, at: Date.now() };
  }
  const { body, at } = cachedKev;
  return {
    entry: body.vulnerabilities.find(({ cveID }) => cveID === id),
    version: body.dateReleased,
    at: new Date(at).toISOString(),
    cached: previous === cachedKev,
  };
}

async function findEpss(id: string, signal: AbortSignal) {
  const url = new URL(epss.endpoint);
  url.searchParams.set("cve", id);
  const result = await providerJson(url, "application/json", signal);
  const row = parse(epssResponse, result.found ? result.body : null).data[0];
  if (row && row.cve !== id)
    throw new LookupError(502, {
      code: "upstream_failure",
      message: "FIRST returned a different CVE.",
    });
  return row;
}

async function priority(id: string, signal: AbortSignal) {
  const [catalog, probability] = await Promise.allSettled([
    findKev(id, signal),
    findEpss(id, signal),
  ]);
  const observedAt = new Date().toISOString();
  if (catalog.status === "rejected" && probability.status === "rejected") {
    if (
      catalog.reason instanceof LookupError &&
      probability.reason instanceof LookupError &&
      catalog.reason.issue.code === probability.reason.issue.code
    )
      throw catalog.reason;
    throw new LookupError(502, {
      code: "upstream_failure",
      message: "CISA and FIRST could not provide results.",
    });
  }
  const kevData = catalog.status === "fulfilled" ? catalog.value : undefined;
  const score =
    probability.status === "fulfilled" ? probability.value : undefined;
  const percent = (value: string) => (Number(value) * 100).toFixed(2) + "%";
  const warnings = [
    "KEV reflects CISA catalog inclusion. EPSS estimates 30-day exploitation probability and reports a relative percentile. CVSS severity measures a separate property.",
  ];
  if (catalog.status === "rejected" && catalog.reason instanceof LookupError)
    warnings.push("CISA · " + catalog.reason.issue.message);
  if (
    probability.status === "rejected" &&
    probability.reason instanceof LookupError
  )
    warnings.push("FIRST · " + probability.reason.issue.message);
  return completed(
    {
      facts: [
        ["CVE", id],
        [
          "KEV catalog status",
          kevData
            ? kevData.entry
              ? "Listed"
              : "Absent from returned catalog"
            : "Unavailable",
        ],
        ["CISA catalog version date", kevData?.version ?? "Unavailable"],
        [
          "CISA snapshot",
          kevData
            ? kevData.cached
              ? "Cached"
              : "Retrieved for this lookup"
            : "Unavailable",
        ],
        ["KEV addition date", kevData?.entry?.dateAdded ?? "Unavailable"],
        [
          "EPSS probability",
          score
            ? percent(score.epss)
            : probability.status === "fulfilled"
              ? "No score returned"
              : "Unavailable",
        ],
        ["EPSS percentile", score ? percent(score.percentile) : "Unavailable"],
        ["EPSS score date", score?.date ?? "Unavailable"],
      ],
      links: [
        { label: "CISA catalog", url: kev.url },
        { label: "FIRST EPSS", url: epss.url },
      ],
    },
    [
      source(
        kev,
        kevData ? (kevData.entry ? "success" : "empty") : "failed",
        kevData?.at ?? observedAt,
      ),
      source(
        epss,
        probability.status === "fulfilled"
          ? score
            ? "success"
            : "empty"
          : "failed",
        observedAt,
      ),
    ],
    warnings,
    catalog.status === "rejected" || probability.status === "rejected",
  );
}

export async function lookupSecurityAdvisory(
  input: z.output<typeof advisoryInput>,
  signal: AbortSignal,
) {
  if (input.mode === "package") return packageAdvisories(input, signal);
  return input.mode === "cve"
    ? lookupCve(input.cve, signal)
    : priority(input.cve, signal);
}
