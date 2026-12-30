import { z } from "zod";
import { observeContact, observeWebsite } from "@/lib/network/website";
import {
  approvedWebsiteUrls,
  securityContactEnabled,
  securityRedirectsEnabled,
} from "@/lib/network/website-targets";
import { normalizeDomain } from "@/lib/network/input";
import { parseSecurityContact } from "@/lib/network/security-contact";
import { observationPoint } from "@/lib/network/settings";
import {
  errorReply,
  LookupError,
  lookupDeadline,
  readLookupRequest,
  reply,
  unavailable,
} from "@/lib/network/transport";
import type {
  SecurityData,
  SecurityResult,
} from "@/lib/tools/security-results";

export const runtime = "nodejs";
export const maxDuration = 10;
const input = z.strictObject({
  mode: z.enum(["redirects", "contact"]),
  target: z.string().trim().min(1).max(2048),
});

export async function POST(request: Request) {
  try {
    if (!securityRedirectsEnabled)
      throw unavailable(
        "Direct security observations are awaiting authorized targets and deployment verification.",
      );
    const parsed = input.safeParse(await readLookupRequest(request));
    if (!parsed.success)
      throw new LookupError(400, {
        code: "invalid_input",
        message: "Choose an approved target.",
      });
    const { mode, target } = parsed.data;
    const signal = lookupDeadline(request);
    const context = { method: "server", freshness: "observed" } as const;
    if (mode === "redirects") {
      const result = await observeWebsite(
        target,
        mode,
        approvedWebsiteUrls,
        signal,
      );
      if (!("data" in result)) return reply(result);
      const sample = result.data.attempts[0];
      const hops = sample.hops ?? [];
      if (!hops.length && sample.error)
        throw new LookupError(
          sample.error.code === "not_permitted"
            ? 403
            : sample.error.code === "timeout"
              ? 504
              : 502,
          sample.error,
        );
      const warning = sample.error?.message ?? sample.note;
      const output: SecurityResult = {
        ...context,
        status: result.status,
        observedAt: result.observedAt,
        sources: [{ name: observationPoint, observedAt: result.observedAt }],
        warnings: [
          "Checks up to two approved redirects. HEAD behavior can differ from a browser GET request.",
          ...(warning ? [warning] : []),
        ],
        data: {
          table: {
            headers: ["Step", "Scheme", "Host", "Path", "HTTP status"],
            rows: hops.map(({ url, statusCode }, index) => {
              const step = new URL(url);
              return [
                String(index + 1),
                step.protocol.slice(0, -1).toUpperCase(),
                step.host,
                step.pathname,
                String(statusCode),
              ];
            }),
          },
          findings: [
            {
              rule: "HTTPS transport observed in approved chain",
              status: warning
                ? "Uncertain"
                : hops.at(-1)?.url.startsWith("https:")
                  ? "Observed"
                  : "Warning",
              evidence:
                warning ??
                (hops.at(-1)?.url.startsWith("https:")
                  ? "The last observed response used HTTPS."
                  : "The last observed response used HTTP."),
              action:
                "Prefer an approved HTTPS endpoint and review each redirect target.",
              limit:
                "Only the tested route, approved hops, and HEAD result are observed.",
            },
          ],
        },
      };
      return reply(output);
    }
    if (!securityContactEnabled)
      throw unavailable("An approved HTTPS security.txt target is required.");
    const name = normalizeDomain(target);
    if (!name)
      throw new LookupError(400, {
        code: "invalid_input",
        message: "Enter an approved domain without a path or port.",
      });
    const url = new URL("https://" + name + "/.well-known/security.txt");
    const result = await observeContact(url, approvedWebsiteUrls, signal);
    const observedAt = new Date().toISOString();
    if (result.status === 429)
      throw new LookupError(429, {
        code: "rate_limited",
        message: "The target is rate-limiting requests.",
      });
    if (result.status === 504)
      throw new LookupError(504, {
        code: "timeout",
        message: "The target reported a gateway timeout.",
      });
    if (result.status !== 200 || result.body === undefined) {
      const missing = result.status === 404 || result.status === 410;
      return reply<SecurityData>({
        ...context,
        status: "partial",
        observedAt,
        sources: [{ name: observationPoint, observedAt }],
        data: {
          facts: [["HTTP status", String(result.status)]],
          findings: [
            {
              rule: "HTTPS security.txt availability",
              status: missing ? "Missing" : "Uncertain",
              evidence: missing
                ? "The approved endpoint reports that the document is missing."
                : result.status === 200
                  ? "The document did not use a supported UTF-8 text/plain response."
                  : "The endpoint did not return HTTP 200. Redirects are not followed.",
              action:
                "Review the standard HTTPS path and serve the document as UTF-8 text/plain.",
              limit: "This check visits one exact approved endpoint.",
            },
          ],
        },
      });
    }
    return reply<SecurityData>({
      ...context,
      status: "success",
      observedAt,
      sources: [{ name: observationPoint, observedAt }],
      data: parseSecurityContact(result.body, url.href),
    });
  } catch (error) {
    return errorReply(error, "server");
  }
}
