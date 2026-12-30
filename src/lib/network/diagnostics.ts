import { z } from "zod";
import { queryResolver } from "./dns";
import { dnsInput, rdapInput, reverseName } from "./input";
import { lookupRegistration } from "./rdap";
import { observationPoint } from "./settings";
import { LookupError } from "./transport";
import type { DnsTimingResult, HostResult } from "./diagnostics-types";
import { resolvers, type DnsObservation, type RdapResult } from "./types";

export const diagnosticsInput = z.union([
  z.strictObject({
    mode: z.literal("host"),
    query: z.string().trim().min(1).max(1024),
  }),
  z.strictObject({
    mode: z.literal("timing"),
    name: z.string().max(1024),
    type: z.string().max(8),
    resolver: z.string().max(16),
  }),
]);

export async function hostInformation(
  query: string,
  signal: AbortSignal,
): Promise<HostResult> {
  const input = rdapInput.safeParse({ query });
  if (!input.success)
    throw new LookupError(400, {
      code: "invalid_input",
      message: input.error.issues[0].message,
    });
  const host = input.data;
  const resolver = "cloudflare";
  const queries: DnsObservation["query"][] =
    host.kind === "domain"
      ? [
          { name: host.value, type: "A", resolver },
          { name: host.value, type: "AAAA", resolver },
        ]
      : [{ name: reverseName(host.value), type: "PTR", resolver }];

  // DNS and registration are independent observations.
  const [observations, registration] = await Promise.all([
    Promise.all(queries.map((question) => queryResolver(question, signal))),
    host.kind === "ip"
      ? lookupRegistration(host, signal).catch(
          (error: unknown): RdapResult => ({
            status:
              error instanceof LookupError && error.status === 503
                ? "unavailable"
                : "failed",
            method: "provider",
            error:
              error instanceof LookupError
                ? error.issue
                : {
                    code: "upstream_failure",
                    message: "Registration lookup failed.",
                  },
          }),
        )
      : undefined,
  ]);
  const partial =
    observations.some(
      (row) => row.state === "failed" || row.state === "truncated",
    ) || Boolean(registration && "error" in registration);
  return {
    status: partial ? "partial" : "success",
    method: "provider",
    freshness: "observed",
    observedAt: new Date().toISOString(),
    data: { host: host.value, observations, registration },
  };
}

export async function dnsResponseTest(
  input: Extract<z.output<typeof diagnosticsInput>, { mode: "timing" }>,
  signal: AbortSignal,
): Promise<DnsTimingResult> {
  const parsed = dnsInput.safeParse({ ...input, mode: "lookup" });
  if (!parsed.success || parsed.data.mode !== "lookup") {
    throw new LookupError(400, {
      code: "invalid_input",
      message: "Enter a valid DNS name, record type, and public resolver.",
    });
  }
  const { name, type, resolver } = parsed.data;
  const attempts: { elapsedMs: number; observation: DnsObservation }[] = [];
  for (let attempt = 0; attempt < 3; attempt++) {
    if (signal.aborted) break;
    const start = performance.now();
    const observation = await queryResolver({ name, type, resolver }, signal);
    attempts.push({ elapsedMs: performance.now() - start, observation });
    if (
      observation.state === "failed" &&
      observation.error.code === "rate_limited"
    )
      break;
  }
  if (!attempts.length)
    throw new LookupError(504, {
      code: "timeout",
      message: "The lookup did not finish in time.",
    });
  return {
    status:
      attempts.length < 3 ||
      attempts.some(
        ({ observation }) =>
          observation.state === "failed" || observation.state === "truncated",
      )
        ? "partial"
        : "success",
    method: "provider",
    freshness: "observed",
    observedAt: new Date().toISOString(),
    sources: [resolvers[resolver]],
    data: { kind: "dns-timing", observationPoint, attempts },
  };
}
