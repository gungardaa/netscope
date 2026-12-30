import { lookup } from "node:dns/promises";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest, type RequestOptions } from "node:https";
import { parseAddress } from "@/lib/local/ip";
import { classifyIp } from "@/lib/local/ip-classification";
import { normalizePublicIp } from "./input";
import { LookupError } from "./transport";
import { canonicalWebsiteUrl } from "./website-targets";
import { observationPoint } from "./settings";
import type { WebsiteResult, WebsiteSample } from "./diagnostics-types";

type Address = { address: string; family: number };
type Head = { status: number; location?: string };
type ContactResponse = { status: number; body?: string; mediaType?: string };
export type ContactIo = Pick<WebsiteIo, "resolve"> & {
  contact(
    url: URL,
    address: Address,
    signal: AbortSignal,
  ): Promise<ContactResponse>;
};
export type WebsiteIo = {
  resolve(hostname: string, signal: AbortSignal): Promise<Address[]>;
  head(url: URL, address: Address, signal: AbortSignal): Promise<Head>;
};
const redirectStatuses = new Set([301, 302, 303, 307, 308]);
const maxRedirects = 2;
const maxConcurrentRuns = 4;
let activeRuns = 0;

async function resolveHost(hostname: string, signal: AbortSignal) {
  signal.throwIfAborted();
  const resolved = lookup(hostname, { all: true });
  let abort: () => void = () => {};
  try {
    return await Promise.race([
      resolved,
      new Promise<never>((_, reject) => {
        abort = () => reject(signal.reason);
        signal.addEventListener("abort", abort, { once: true });
      }),
    ]);
  } finally {
    signal.removeEventListener("abort", abort);
  }
}

function pinnedRequest<T>(
  url: URL,
  address: Address,
  signal: AbortSignal,
  method: "HEAD" | "GET",
  read: (response: IncomingMessage) => Promise<T> | T,
): Promise<T> {
  return new Promise((resolve, reject) => {
    const send = url.protocol === "https:" ? httpsRequest : httpRequest;
    const options: RequestOptions = {
      method,
      agent: false,
      rejectUnauthorized: true,
      family: address.family,
      lookup: (_hostname, _options, callback) =>
        callback(null, address.address, address.family),
      headers: {
        Accept: method === "HEAD" ? "*/*" : "text/plain",
        "Cache-Control": "no-cache",
        "Accept-Encoding": "identity",
      },
      maxHeaderSize: 8192,
      signal,
    };
    const request = send(url, options, (response) => {
      response.once("error", reject);
      void Promise.resolve()
        .then(() => read(response))
        .then(resolve, reject)
        .finally(() => response.destroy());
    });
    request.once("error", reject);
    request.end();
  });
}

function requestHead(url: URL, address: Address, signal: AbortSignal) {
  return pinnedRequest(url, address, signal, "HEAD", (response) => {
    const status = response.statusCode;
    if (status === undefined) throw new Error("Missing HTTP status");
    return { status, location: response.headers.location };
  });
}

const maxContactBytes = 32768;
function requestContact(url: URL, address: Address, signal: AbortSignal) {
  return pinnedRequest(
    url,
    address,
    signal,
    "GET",
    async (response): Promise<ContactResponse> => {
      const status = response.statusCode;
      if (status === undefined) throw new Error("Missing HTTP status");
      const mediaType = response.headers["content-type"]?.toLowerCase();
      if (
        status !== 200 ||
        !mediaType ||
        !/^text\/plain(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?\s*$/.test(
          mediaType,
        )
      )
        return { status, mediaType };
      const encoding = response.headers["content-encoding"];
      if (
        (encoding && encoding.toLowerCase() !== "identity") ||
        Number(response.headers["content-length"]) > maxContactBytes
      )
        throw new Error("Unsupported body format or length");
      let size = 0;
      let body = "";
      const decoder = new TextDecoder("utf-8", { fatal: true });
      for await (const chunk of response as AsyncIterable<Buffer>) {
        size += chunk.byteLength;
        if (size > maxContactBytes) throw new Error("Body limit exceeded");
        body += decoder.decode(chunk, { stream: true });
      }
      return { status, body: body + decoder.decode(), mediaType };
    },
  );
}

const nodeIo: WebsiteIo = { resolve: resolveHost, head: requestHead };

function publicWebsiteAddress(address: string) {
  const normalized = normalizePublicIp(address);
  if (!normalized) return null;
  const { classification } = classifyIp(parseAddress(normalized.ip));
  return classification === "Public unicast range" ||
    classification === "Global unicast range"
    ? normalized
    : null;
}

async function approvedAddress(
  url: URL,
  signal: AbortSignal,
  io: Pick<WebsiteIo, "resolve">,
) {
  signal.throwIfAborted();
  const answers = await io.resolve(url.hostname, signal);
  const publicAnswers = answers.map(({ address }) =>
    publicWebsiteAddress(address),
  );
  if (!answers.length || publicAnswers.some((answer) => !answer))
    throw new LookupError(403, {
      code: "not_permitted",
      message: "The target did not resolve exclusively to public addresses.",
    });
  const first = publicAnswers[0]!;
  return { address: first.ip, family: first.family === "IPv4" ? 4 : 6 };
}

async function withWebsiteSlot<T>(observe: () => Promise<T>) {
  if (activeRuns >= maxConcurrentRuns)
    throw new LookupError(429, {
      code: "rate_limited",
      message:
        "NetScope is handling several website checks. Try again shortly.",
      retryAfterSeconds: 2,
    });
  activeRuns++;
  try {
    return await observe();
  } finally {
    activeRuns--;
  }
}

export async function observeContact(
  target: URL,
  approved: ReadonlySet<string>,
  signal: AbortSignal,
  io: ContactIo = { resolve: resolveHost, contact: requestContact },
) {
  const url = canonicalWebsiteUrl(target.href);
  if (
    !url ||
    url.protocol !== "https:" ||
    url.pathname !== "/.well-known/security.txt" ||
    !approved.has(url.href)
  )
    throw new LookupError(403, {
      code: "not_permitted",
      message:
        "Choose a domain with an exact security.txt endpoint approved by the NetScope operator.",
    });
  return withWebsiteSlot(async () => {
    try {
      const address = await approvedAddress(url, signal, io);
      return await io.contact(url, address, signal);
    } catch (error) {
      if (error instanceof LookupError) throw error;
      throw new LookupError(signal.aborted ? 504 : 502, {
        code: signal.aborted ? "timeout" : "upstream_failure",
        message: signal.aborted
          ? "The security.txt request timed out."
          : "The target did not return a usable bounded security.txt response.",
      });
    }
  });
}

async function sample(
  initial: URL,
  approved: ReadonlySet<string>,
  follow: boolean,
  signal: AbortSignal,
  io: WebsiteIo,
  includeHops: boolean,
): Promise<WebsiteSample> {
  const started = performance.now();
  let destination = initial;
  let redirects = 0;
  const hops: NonNullable<WebsiteSample["hops"]> = [];
  const result = () => ({
    url: destination.href,
    redirects,
    elapsedMs: performance.now() - started,
    ...(includeHops ? { hops } : {}),
  });
  try {
    for (;;) {
      const address = await approvedAddress(destination, signal, io);
      const { status, location } = await io.head(destination, address, signal);
      hops.push({ url: destination.href, statusCode: status });

      if (includeHops && status === 429)
        return {
          ...result(),
          statusCode: status,
          note: "The target is rate-limiting requests.",
        };
      if (!follow || !redirectStatuses.has(status))
        return { ...result(), statusCode: status };
      const observation = { ...result(), statusCode: status };
      if (!location)
        return {
          ...observation,
          note: "The redirect response had no Location header.",
        };
      if (redirects >= maxRedirects)
        return { ...observation, note: "The redirect limit was reached." };
      let next: URL | null = null;
      try {
        next = canonicalWebsiteUrl(new URL(location, destination).href);
      } catch {
        /* Invalid redirect targets stop the chain. */
      }
      if (
        !next ||
        !approved.has(next.href) ||
        (destination.protocol === "https:" && next.protocol !== "https:")
      ) {
        return {
          ...observation,
          note: "The redirect stopped at the boundary of the approved targets.",
        };
      }
      if (hops.some(({ url }) => url === next.href))
        return { ...observation, note: "A redirect loop was detected." };
      destination = next;
      redirects++;
    }
  } catch (error) {
    return {
      ...result(),
      error:
        error instanceof LookupError
          ? error.issue
          : signal.aborted
            ? {
                code: "timeout",
                message: "The HTTP request did not finish in time.",
              }
            : {
                code: "upstream_failure",
                message:
                  "The target did not complete a usable HTTP response. DNS, connection, or TLS may have failed.",
              },
    };
  }
}

export async function observeWebsite(
  input: string,
  mode: "status" | "latency" | "redirects",
  approved: ReadonlySet<string>,
  signal: AbortSignal,
  io: WebsiteIo = nodeIo,
): Promise<WebsiteResult> {
  const target = canonicalWebsiteUrl(input);
  if (
    !target ||
    !approved.has(target.href) ||
    (mode === "latency" && target.protocol !== "https:")
  ) {
    throw new LookupError(403, {
      code: "not_permitted",
      message: "Choose an exact URL approved by the NetScope operator.",
    });
  }
  return withWebsiteSlot(async () => {
    const attempts: WebsiteSample[] = [];
    const limit = mode === "latency" ? 3 : 1;
    for (let i = 0; i < limit; i++) {
      if (signal.aborted) break;
      const observation = await sample(
        target,
        approved,
        mode !== "latency",
        signal,
        io,
        mode === "redirects",
      );
      attempts.push(observation);
      if (
        observation.statusCode === 429 ||
        observation.error?.code === "not_permitted"
      )
        break;
    }
    if (!attempts.length)
      throw new LookupError(504, {
        code: "timeout",
        message: "The HTTP check timed out.",
      });
    const partial =
      attempts.length < limit || attempts.some((row) => row.error || row.note);
    return {
      status: partial ? "partial" : "success",
      method: "server",
      freshness: "observed",
      observedAt: new Date().toISOString(),
      data: { kind: "website", attempts, observationPoint },
    };
  });
}
