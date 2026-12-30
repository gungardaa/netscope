import { z } from "zod";
import type { ToolError } from "@/lib/tools/results";
import { reverseName, type DnsInput } from "./input";
import { LookupError, providerJson } from "./transport";
import {
  recordTypes,
  resolvers,
  type DnsObservation,
  type DnsResult,
  type RecordType,
  type Resolver,
} from "./types";

const endpoints: Record<Resolver, string> = {
  cloudflare: "https://cloudflare-dns.com/dns-query",
  google: "https://dns.google/resolve",
};
const overviewTypes: RecordType[] = [
  "A",
  "AAAA",
  "MX",
  "TXT",
  "NS",
  "CNAME",
  "SOA",
  "CAA",
];
const responseCodes = [
  "NOERROR",
  "FORMERR",
  "SERVFAIL",
  "NXDOMAIN",
  "NOTIMP",
  "REFUSED",
];

const answerSchema = z.object({
  Status: z.number().int().min(0).max(4095),
  AD: z.boolean().optional(),
  CD: z.boolean().optional(),
  TC: z.boolean().optional(),
  Answer: z
    .array(
      z.object({
        name: z.string().min(1).max(1024),
        type: z.number().int().min(1).max(65535),
        TTL: z.number().int().min(0).max(0xffffffff),
        data: z.string().max(8192),
      }),
    )
    .max(128)
    .optional(),
});

export async function queryResolver(
  query: DnsObservation["query"],
  signal: AbortSignal,
): Promise<DnsObservation> {
  try {
    const url = new URL(endpoints[query.resolver]);
    url.searchParams.set("name", query.name + ".");
    url.searchParams.set("type", String(recordTypes[query.type]));
    if (query.resolver === "google")
      url.searchParams.set("edns_client_subnet", "0.0.0.0/0");
    const upstream = await providerJson(url, "application/dns-json", signal);
    const parsed = answerSchema.safeParse(
      upstream.found ? upstream.body : null,
    );
    if (!parsed.success) {
      throw new LookupError(502, {
        code: "upstream_failure",
        message: "The resolver returned an invalid DNS response.",
      });
    }
    const { Status, AD, CD, TC, Answer = [] } = parsed.data;
    const observedAt = new Date().toISOString();
    const responseCode = responseCodes[Status] ?? "RCODE " + Status;
    if (Status !== 0 && Status !== 3) {
      return {
        query,
        observedAt,
        state: "failed",
        responseCode,
        error: {
          code: "upstream_failure",
          message: "The resolver returned " + responseCode + ".",
        },
      };
    }
    return {
      query,
      observedAt,
      responseCode,
      state: TC
        ? "truncated"
        : Status === 3
          ? "nxdomain"
          : Answer.some((record) => record.type === recordTypes[query.type])
            ? "answer"
            : "empty",
      flags: { authenticated: AD, checkingDisabled: CD, truncated: TC },
      records: Answer.map(({ name, type, TTL, data }) => ({
        name,
        type,
        ttl: TTL,
        value: data,
      })),
    };
  } catch (cause) {
    const error: ToolError =
      cause instanceof LookupError
        ? cause.issue
        : { code: "upstream_failure", message: "The resolver lookup failed." };
    return {
      query,
      observedAt: new Date().toISOString(),
      state: "failed",
      error,
    };
  }
}

export async function lookupDns(
  input: DnsInput,
  signal: AbortSignal,
): Promise<{ result: DnsResult; status: number }> {
  let queries: DnsObservation["query"][];
  if (input.mode === "lookup")
    queries = [
      { name: input.name, type: input.type, resolver: input.resolver },
    ];
  else if (input.mode === "reverse")
    queries = [
      { name: reverseName(input.ip), type: "PTR", resolver: input.resolver },
    ];
  else if (input.mode === "overview")
    queries = overviewTypes.map((type) => ({
      name: input.name,
      type,
      resolver: input.resolver,
    }));
  else
    queries = (["cloudflare", "google"] as const).map((resolver) => ({
      name: input.name,
      type: input.type,
      resolver,
    }));
  const observations: DnsObservation[] = [];
  for (let index = 0; index < queries.length; index += 4) {
    observations.push(
      ...(await Promise.all(
        queries
          .slice(index, index + 4)
          .map((query) => queryResolver(query, signal)),
      )),
    );
  }

  const failures = observations.filter(
    (observation) => observation.state === "failed",
  );
  const sources = observations.map(({ query, state, observedAt }) => ({
    ...resolvers[query.resolver],
    observedAt,
    status:
      state === "failed"
        ? ("failed" as const)
        : state === "empty" || state === "nxdomain"
          ? ("empty" as const)
          : ("success" as const),
  }));
  const context = {
    method: "provider" as const,
    sources,
    observedAt: new Date().toISOString(),
  };
  if (failures.length === observations.length) {
    const first = failures[0].error;
    const commonError = failures.every(
      ({ error }) => error.code === first.code,
    );
    const delays = failures.flatMap(({ error }) =>
      error.retryAfterSeconds === undefined ? [] : [error.retryAfterSeconds],
    );
    const error: ToolError = commonError
      ? {
          ...first,
          retryAfterSeconds: delays.length ? Math.max(...delays) : undefined,
        }
      : {
          code: "upstream_failure",
          message: "No resolver returned a usable DNS response.",
        };
    const status =
      error.code === "rate_limited"
        ? 429
        : error.code === "timeout"
          ? 504
          : 502;
    const warnings =
      failures.length > 1
        ? failures.map(
            ({ query, error }) =>
              resolvers[query.resolver].name +
              " · " +
              query.type +
              " · " +
              error.message,
          )
        : undefined;
    return {
      status,
      result: { ...context, status: "failed", error, warnings },
    };
  }
  return {
    status: 200,
    result: {
      ...context,
      freshness: "observed",
      status:
        failures.length ||
        observations.some(({ state }) => state === "truncated")
          ? "partial"
          : "success",
      data: { observations },
    },
  };
}
