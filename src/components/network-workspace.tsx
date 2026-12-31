"use client";

import {
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
  type FormEvent,
} from "react";
import { ToolForm, ResultPanel } from "./tool-controls";
import { ResultFacts, ResultTable } from "./result-data";
import { DnsDetails, RegistrationDetails } from "./network-results";
import {
  resolvers,
  recordTypes,
  type ConnectionResult,
  type DnsResult,
  type RdapResult,
} from "@/lib/network/types";
import {
  healthResponse,
  timeSummary,
  type BrowserDiagnostic,
  type BrowserResult,
  type DnsTimingData,
  type HostData,
  type WebsiteData,
} from "@/lib/network/diagnostics-types";
import type { ToolMethod, ToolResult } from "@/lib/tools/results";

const modes = {
  "dns-lookup": "lookup",
  "domain-dns-overview": "overview",
  "dns-resolver-comparison": "compare",
  "rdap-registration-lookup": "rdap",
  "reverse-dns": "reverse",
  "public-ip-information": "connection",
  "host-information": "host",
  "dns-response-test": "timing",
  "connection-diagnostics": "health",
  "http-status-check": "status",
  "http-latency": "latency",
} as const;
type Mode = (typeof modes)[keyof typeof modes];
type Output =
  | Extract<
      DnsResult | RdapResult | ConnectionResult,
      { data: unknown }
    >["data"]
  | HostData
  | DnsTimingData
  | BrowserDiagnostic
  | WebsiteData;
type LookupResult = ToolResult<Output>;

const subscribeToHydration = () => () => {};
const ms = (value: number) => value.toFixed(1) + " ms";

const disclosures: Record<Mode, string> = {
  lookup:
    "Sends the DNS name and record type to NetScope and the selected public resolver.",
  overview:
    "Sends the DNS name to NetScope and queries eight record types with the selected public resolver.",
  compare:
    "Sends the DNS name and record type to both Cloudflare 1.1.1.1 and Google Public DNS through NetScope.",
  reverse:
    "Sends the IP address to NetScope and its reverse DNS name to the selected public resolver.",
  rdap: "Sends your query to NetScope and the matching reviewed Verisign or ARIN registry. NetScope uses the IANA bootstrap to select the registry.",
  connection:
    "Asks NetScope for the public IP address observed by Vercel for this connection.",
  host: "Sends the DNS name or the IP address’s PTR name to Cloudflare 1.1.1.1 through NetScope. An eligible IP allocation query also goes to ARIN.",
  timing:
    "NetScope sends up to three sequential HTTPS requests for one DNS question to the selected resolver.",
  health:
    "Sends one request from this browser to the NetScope health endpoint.",
  status:
    "NetScope sends a HEAD request to the exact approved URL. Redirects are limited to approved destinations.",
  latency:
    "NetScope sends up to three HTTPS HEAD requests to the exact approved URL and records elapsed response times.",
};

function methodFor(mode: Mode): ToolMethod {
  if (mode === "health") return "browser-request";
  return mode === "connection" || mode === "status" || mode === "latency"
    ? "server"
    : "provider";
}

function fallback(mode: Mode, response?: Response): LookupResult {
  const method = methodFor(mode);
  if (response?.status === 429)
    return {
      status: "failed",
      method,
      error: {
        code: "rate_limited",
        message: "The request limit was reached. Wait a moment and try again.",
        retryAfterSeconds: retryAfter(response),
      },
    };
  if (response?.status === 504)
    return {
      status: "failed",
      method,
      error: {
        code: "timeout",
        message: "The request did not finish in time.",
      },
    };
  return {
    status: "unavailable",
    method,
    error: {
      code: "unavailable",
      message: "The diagnostic service could not be reached.",
    },
  };
}

function retryAfter(response: Response) {
  const seconds = response.headers.get("Retry-After") ?? "";
  return /^\d{1,5}$/.test(seconds)
    ? Math.min(86400, Number(seconds))
    : undefined;
}

async function checkBrowserConnection(
  signal: AbortSignal,
): Promise<BrowserResult> {
  const deadline = AbortSignal.timeout(4000);
  const started = performance.now();
  try {
    const response = await fetch("/api/health", {
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
      signal: AbortSignal.any([signal, deadline]),
    });
    const data: unknown = response.ok
      ? await response.json().catch(() => null)
      : null;
    const confirmed = Boolean(
      data &&
      typeof data === "object" &&
      "service" in data &&
      data.service === healthResponse.service &&
      "status" in data &&
      data.status === healthResponse.status,
    );
    return {
      method: "browser-request",
      status: confirmed ? "success" : "partial",
      freshness: "observed",
      observedAt: new Date().toISOString(),
      data: {
        kind: "health",
        statusCode: response.status,
        observationPoint: "This browser to NetScope",
        elapsedMs: performance.now() - started,
        confirmed,
      },
    };
  } catch {
    return {
      method: "browser-request",
      status: "unavailable",
      observedAt: new Date().toISOString(),
      error: deadline.aborted
        ? {
            code: "timeout",
            message:
              "The browser did not receive NetScope’s health response within 4 seconds.",
          }
        : {
            code: "unavailable",
            message:
              "This browser could not complete the request to NetScope. The connection result is inconclusive.",
          },
    };
  }
}

async function makeRequest(
  mode: Mode,
  form: FormData,
  signal: AbortSignal,
): Promise<LookupResult> {
  if (mode === "health") return checkBrowserConnection(signal);
  let response: Response;
  if (mode === "connection") {
    response = await fetch("/api/connection", {
      signal,
      cache: "no-store",
      redirect: "error",
    });
  } else {
    const fields = Object.fromEntries(form);
    const route =
      mode === "rdap"
        ? "rdap"
        : mode === "host" || mode === "timing"
          ? "diagnostics"
          : mode === "status" || mode === "latency"
            ? "website"
            : "dns";
    response = await fetch("/api/" + route, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(mode === "rdap" ? fields : { ...fields, mode }),
      signal,
      cache: "no-store",
      redirect: "error",
    });
  }
  const payload = response.headers
    .get("content-type")
    ?.includes("application/json")
    ? ((await response.json().catch((error: unknown) => {
        if (error instanceof SyntaxError) return null;
        throw error;
      })) as LookupResult | null)
    : null;
  return payload &&
    typeof payload === "object" &&
    (((payload.status === "success" || payload.status === "partial") &&
      "data" in payload &&
      payload.data &&
      typeof payload.data === "object") ||
      ((payload.status === "unavailable" || payload.status === "failed") &&
        "error" in payload &&
        typeof payload.error?.message === "string"))
    ? payload
    : fallback(mode, response);
}

function TimingSummary({
  values,
  attempted,
}: {
  values: number[];
  attempted: number;
}) {
  const summary = timeSummary(values);
  return (
    <ResultFacts
      items={[
        [
          "Completed responses",
          values.length + " of " + attempted + " attempts",
        ],
        ...(summary
          ? ([
              ["Minimum", ms(summary.minimum)],
              ["Median", ms(summary.median)],
              ["Maximum", ms(summary.maximum)],
            ] as const)
          : []),
      ]}
    />
  );
}

function OutputDetails({
  data,
  sources,
  mode,
}: {
  data: Output;
  sources: LookupResult["sources"];
  mode: Mode;
}) {
  if ("observations" in data) {
    return (
      <>
        {"host" in data && <p>Records for {data.host}</p>}
        <DnsDetails
          observations={data.observations}
          compare={mode === "compare"}
        />
        {"registration" in data && data.registration && (
          <section className="diagnostic-detail">
            <h3>IP allocation</h3>
            {"data" in data.registration ? (
              <RegistrationDetails
                data={data.registration.data}
                sources={data.registration.sources}
              />
            ) : (
              <p className="local-error">{data.registration.error.message}</p>
            )}
          </section>
        )}
      </>
    );
  }
  if ("ip" in data)
    return (
      <ResultFacts
        items={[
          ["Observed public IP", data.ip],
          ["Address family", data.family],
        ]}
      />
    );
  if ("record" in data)
    return <RegistrationDetails data={data} sources={sources} />;
  if (data.kind === "health")
    return (
      <>
        <p>
          {data.confirmed
            ? "NetScope replied with its health response."
            : "A response arrived. The health check is inconclusive."}
        </p>
        <ResultFacts
          items={[
            ["Observation point", data.observationPoint],
            ["HTTP status", String(data.statusCode)],
            ["Elapsed request time", ms(data.elapsedMs)],
          ]}
        />
        <p className="method">This measures one browser request to NetScope.</p>
      </>
    );
  if (data.kind === "dns-timing") {
    const query = data.attempts[0]?.observation.query;
    return (
      <>
        {query && (
          <p>
            {query.type} lookup for {query.name} via{" "}
            {resolvers[query.resolver].name}
          </p>
        )}
        <p className="method">
          {data.observationPoint}. Time includes the HTTPS request and reading
          the resolver response. The resolver may serve cached DNS data.
        </p>
        <TimingSummary
          attempted={data.attempts.length}
          values={data.attempts
            .filter(
              ({ observation }) =>
                observation.state !== "failed" &&
                observation.state !== "truncated",
            )
            .map(({ elapsedMs }) => elapsedMs)}
        />
        <ResultTable
          headers={["Attempt", "Elapsed", "Outcome", "Requested records"]}
          rows={data.attempts.map(({ observation, elapsedMs }, i) => [
            String(i + 1),
            ms(elapsedMs),
            observation.state === "failed"
              ? observation.error.message
              : observation.responseCode +
                (observation.state === "truncated" ? " (truncated)" : ""),
            observation.state === "failed"
              ? "Unavailable"
              : observation.records
                  .filter(
                    (record) =>
                      record.type === recordTypes[observation.query.type],
                  )
                  .map((record) => record.value)
                  .join(", ") || "None",
          ])}
        />
      </>
    );
  }
  return (
    <>
      <p className="method">
        {data.observationPoint}. Elapsed time includes address resolution,
        connection setup, and waiting for HTTP response headers.
      </p>
      {mode === "latency" && (
        <TimingSummary
          attempted={data.attempts.length}
          values={data.attempts
            .filter((attempt) => attempt.statusCode !== undefined)
            .map((attempt) => attempt.elapsedMs)}
        />
      )}
      <ResultTable
        headers={[
          "Attempt",
          "Destination",
          "HTTP status",
          "Redirects followed",
          "Elapsed",
          "Details",
        ]}
        rows={data.attempts.map((attempt, i) => [
          String(i + 1),
          attempt.url,
          attempt.statusCode === undefined
            ? "Unavailable"
            : String(attempt.statusCode),
          String(attempt.redirects),
          ms(attempt.elapsedMs),
          attempt.note ?? attempt.error?.message ?? "Response headers received",
        ])}
      />
    </>
  );
}

function NetworkFields({ mode }: { mode: Mode }) {
  const website = mode === "status" || mode === "latency";
  const label = website
    ? "Approved website URL"
    : mode === "rdap"
      ? "Registered domain or public IP"
      : mode === "host"
        ? "DNS name or public IP"
        : mode === "reverse"
          ? "IP address"
          : "DNS name";
  return (
    <>
      {mode !== "connection" && mode !== "health" && (
        <div className="field">
          <label htmlFor="lookup-input">{label}</label>
          <input
            id="lookup-input"
            aria-describedby={
              mode === "rdap" || mode === "reverse"
                ? "lookup-input-hint"
                : undefined
            }
            name={
              website
                ? "url"
                : mode === "host" || mode === "rdap"
                  ? "query"
                  : mode === "reverse"
                    ? "ip"
                    : "name"
            }
            required
            placeholder={
              website
                ? "Use a URL supplied by the operator"
                : mode === "reverse"
                  ? "8.8.8.8"
                  : "example.com"
            }
            spellCheck={false}
            autoComplete="off"
            autoCapitalize="off"
          />
          {mode === "rdap" && (
            <p className="field-hint" id="lookup-input-hint">
              Supported .com and .net domains and IP allocations served directly
              by ARIN.
            </p>
          )}
          {mode === "reverse" && (
            <p className="field-hint" id="lookup-input-hint">
              Public PTR data describes a reverse record. It does not identify
              every site hosted at an address.
            </p>
          )}
        </div>
      )}
      {(mode === "lookup" || mode === "compare" || mode === "timing") && (
        <div className="field">
          <label htmlFor="record-type">Record type</label>
          <select id="record-type" name="type">
            {Object.keys(recordTypes).map((type) => (
              <option key={type}>{type}</option>
            ))}
          </select>
        </div>
      )}
      {(mode === "lookup" ||
        mode === "overview" ||
        mode === "reverse" ||
        mode === "timing") && (
        <div className="field">
          <label htmlFor="lookup-resolver">Public resolver</label>
          <select id="lookup-resolver" name="resolver">
            {Object.entries(resolvers).map(([key, source]) => (
              <option key={key} value={key}>
                {source.name}
              </option>
            ))}
          </select>
        </div>
      )}
    </>
  );
}

export default function NetworkWorkspace({ slug }: { slug: string }) {
  const mode = modes[slug as keyof typeof modes];
  const hydrated = useSyncExternalStore(
    subscribeToHydration,
    () => true,
    () => false,
  );
  const [result, setResult] = useState<LookupResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [canceled, setCanceled] = useState(false);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  async function run(event: FormEvent<HTMLFormElement>) {
    const form = new FormData(event.currentTarget);
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setBusy(true);
    setCanceled(false);
    setResult(null);
    try {
      const response = await makeRequest(mode, form, controller.signal);
      if (!controller.signal.aborted) setResult(response);
    } catch {
      if (!controller.signal.aborted) setResult(fallback(mode));
    } finally {
      if (request.current === controller) {
        request.current = null;
        setBusy(false);
      }
    }
  }

  function cancel() {
    request.current?.abort();
    request.current = null;
    setBusy(false);
    setCanceled(true);
  }

  return (
    <>
      <div inert={!hydrated}>
        <ToolForm
          onSubmit={run}
          busy={busy}
          onCancel={cancel}
          onReset={
            mode !== "health" || result || canceled
              ? () => {
                  setResult(null);
                  setCanceled(false);
                }
              : undefined
          }
          method={disclosures[mode]}
          submitLabel={
            mode === "connection"
              ? "Show public IP"
              : mode === "health"
                ? "Check connection"
                : mode === "status" || mode === "latency" || mode === "timing"
                  ? "Run test"
                  : "Run lookup"
          }
        >
          <fieldset disabled={busy}>
            <NetworkFields mode={mode} />
          </fieldset>
        </ToolForm>
      </div>
      {canceled && <p role="status">Lookup canceled.</p>}
      {result && (
        <ResultPanel
          result={result}
          history={
            result.observedAt &&
            "data" in result &&
            "kind" in result.data &&
            result.data.kind === "health"
              ? {
                  checkedAt: result.observedAt,
                  observation: {
                    toolId: "N05",
                    statusCode: result.data.statusCode,
                    elapsedMs: result.data.elapsedMs,
                    confirmed: result.data.confirmed,
                  },
                }
              : undefined
          }
          exportData={
            "data" in result && !("ip" in result.data) ? result.data : undefined
          }
          copyText={
            "data" in result && "ip" in result.data ? result.data.ip : undefined
          }
        >
          {"data" in result && (
            <OutputDetails
              data={result.data}
              sources={result.sources}
              mode={mode}
            />
          )}
        </ResultPanel>
      )}
    </>
  );
}
