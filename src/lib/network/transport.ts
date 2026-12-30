import type { ToolError, ToolMethod, ToolResult } from "@/lib/tools/results";

export class LookupError extends Error {
  constructor(
    readonly status: number,
    readonly issue: ToolError,
  ) {
    super(issue.message);
  }
}

const maxConcurrentProviderRequests = 16;
let active = 0;

export function unavailable(message: string) {
  return new LookupError(503, { code: "unavailable", message });
}

function invalidProviderResponse() {
  return new LookupError(502, {
    code: "upstream_failure",
    message: "The source returned an unexpected response.",
  });
}

function retryDelay(value: string | null) {
  if (!value) return undefined;
  const seconds = /^\d+$/.test(value)
    ? Number(value)
    : Math.ceil((Date.parse(value) - Date.now()) / 1000);
  return Number.isFinite(seconds)
    ? Math.min(86400, Math.max(0, seconds))
    : undefined;
}

async function boundedJson(message: Request | Response, limit: number) {
  const reader = message.body?.getReader();
  if (!reader) throw new Error("Empty body");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text = "";
  let size = 0;
  try {
    if (Number(message.headers.get("content-length")) > limit)
      throw new RangeError("Body limit");
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) throw new RangeError("Body limit");
      text += decoder.decode(value, { stream: true });
    }
    return JSON.parse(text + decoder.decode()) as unknown;
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export function verifySameOrigin(request: Request) {
  const fetchSite = request.headers.get("sec-fetch-site");
  const origin = request.headers.get("origin");
  if (
    fetchSite === "cross-site" ||
    fetchSite === "same-site" ||
    (origin !== null && origin !== new URL(request.url).origin)
  ) {
    throw new LookupError(403, {
      code: "not_permitted",
      message: "Run the lookup from NetScope.",
    });
  }
}

export async function readLookupRequest(request: Request) {
  verifySameOrigin(request);
  const type = request.headers
    .get("content-type")
    ?.split(";")[0]
    ?.trim()
    .toLowerCase();
  if (type !== "application/json")
    throw new LookupError(400, {
      code: "invalid_input",
      message: "Send a JSON lookup request.",
    });
  try {
    return await boundedJson(request, 4096);
  } catch (error) {
    if (error instanceof RangeError)
      throw new LookupError(413, {
        code: "too_large",
        message: "The lookup request is too large.",
      });
    throw new LookupError(400, {
      code: "invalid_input",
      message: "Enter a valid lookup request.",
    });
  }
}

export function lookupDeadline(request: Request) {
  return AbortSignal.any([request.signal, AbortSignal.timeout(6500)]);
}

export function reply<T>(result: ToolResult<T>, status = 200) {
  const headers = new Headers({
    "Cache-Control": "private, no-store, max-age=0",
    "X-Content-Type-Options": "nosniff",
  });
  if ("error" in result && result.error.retryAfterSeconds !== undefined) {
    headers.set("Retry-After", String(result.error.retryAfterSeconds));
  }
  return Response.json(result, { status, headers });
}

export function errorReply(error: unknown, method: ToolMethod) {
  const reason =
    error instanceof LookupError ? error : invalidProviderResponse();
  return reply(
    {
      status: reason.status === 503 ? "unavailable" : "failed",
      method,
      error: reason.issue,
    },
    reason.status,
  );
}

// Callers construct URLs from fixed HTTPS endpoints and validated components.
export async function providerJson(
  url: URL,
  accept: string,
  signal: AbortSignal,
  allowMissing = false,
  options?: { jsonBody?: unknown; maxBytes?: number; allowPlainJson?: boolean },
) {
  if (active >= maxConcurrentProviderRequests) {
    throw new LookupError(429, {
      code: "rate_limited",
      message: "NetScope is handling several lookups. Try again shortly.",
      retryAfterSeconds: 2,
    });
  }
  active++;
  try {
    const response = await fetch(url, {
      method: options?.jsonBody === undefined ? "GET" : "POST",
      headers:
        options?.jsonBody === undefined
          ? { Accept: accept }
          : { Accept: accept, "Content-Type": "application/json" },
      body:
        options?.jsonBody === undefined
          ? undefined
          : JSON.stringify(options.jsonBody),
      signal,
      redirect: "manual",
      cache: "no-store",
    });
    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      if (allowMissing && response.status === 404)
        return { found: false as const };
      if (response.status === 429) {
        throw new LookupError(429, {
          code: "rate_limited",
          message: "The source is rate-limiting requests.",
          retryAfterSeconds: retryDelay(response.headers.get("retry-after")),
        });
      }
      if (response.status === 504) {
        throw new LookupError(504, {
          code: "timeout",
          message: "The upstream lookup timed out.",
        });
      }
      throw new LookupError(502, {
        code: "upstream_failure",
        message: "The source returned HTTP " + response.status + ".",
      });
    }
    const contentType = response.headers
      .get("content-type")
      ?.split(";")[0]
      ?.trim()
      .toLowerCase();
    if (
      !contentType ||
      (![
        "application/json",
        "application/dns-json",
        "application/rdap+json",
      ].includes(contentType) &&
        !(options?.allowPlainJson && contentType === "text/plain"))
    ) {
      void response.body?.cancel().catch(() => {});
      throw invalidProviderResponse();
    }
    return {
      found: true as const,
      body: await boundedJson(response, options?.maxBytes ?? 256 * 1024),
    };
  } catch (error) {
    if (error instanceof LookupError) throw error;
    if (signal.aborted)
      throw new LookupError(504, {
        code: "timeout",
        message: "The lookup did not finish in time.",
      });
    throw invalidProviderResponse();
  } finally {
    active--;
  }
}
