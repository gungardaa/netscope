import type { LocalOutput } from "@/components/local-workspace";
import { urlOrigin } from "./text";

export function record(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

const timingFields = [
  "blocked",
  "dns",
  "connect",
  "send",
  "wait",
  "receive",
] as const;
const integer = (value: unknown, max: number) =>
  typeof value === "number" &&
  Number.isSafeInteger(value) &&
  value >= 0 &&
  value <= max
    ? value
    : undefined;
const time = (value: unknown) =>
  typeof value === "number" &&
  Number.isFinite(value) &&
  value >= 0 &&
  value <= 1e9
    ? value
    : undefined;

export function inspectHar(text: string): LocalOutput {
  let content: unknown;
  try {
    content = JSON.parse(text);
  } catch {
    throw new Error("Use a valid HAR JSON file.");
  }
  const entries = record(record(content)?.log)?.entries;
  if (!Array.isArray(entries))
    throw new Error("The HAR file must contain a log.entries array.");
  if (entries.length > 20000)
    throw new Error("The HAR file exceeds the 20,000-entry limit.");

  const statuses = new Map<string, number>();
  const rows: {
    position: number;
    method: string;
    origin: string;
    status: string;
    duration?: number;
    body?: number;
    size?: number;
  }[] = [];
  const timings = new Map<string, { count: number; sum: number }>();
  let invalid = 0;
  let totalBody = 0n;
  let bodies = 0;
  let timed = 0;
  let totalTime = 0;
  let totalDecoded = 0n;
  let decoded = 0;

  for (const [index, entry] of entries.entries()) {
    const row = record(entry);
    const request = record(row?.request);
    const response = record(row?.response);
    if (!row || !request || !response) {
      invalid++;
      continue;
    }
    const rawStatus = integer(response.status, 599);
    const status =
      rawStatus !== undefined && rawStatus >= 100
        ? String(rawStatus)
        : "Unknown";
    const method =
      typeof request.method === "string" &&
      /^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE)$/i.test(
        request.method,
      )
        ? request.method.toUpperCase()
        : "Other";
    const origin =
      (typeof request.url === "string" && request.url.length <= 8192
        ? urlOrigin(request.url)
        : undefined) ?? "Unavailable";
    statuses.set(status, (statuses.get(status) ?? 0) + 1);
    const duration = time(row.time);
    const body = integer(response.bodySize, Number.MAX_SAFE_INTEGER);
    const size = integer(
      record(response.content)?.size,
      Number.MAX_SAFE_INTEGER,
    );
    if (body !== undefined) {
      bodies++;
      totalBody += BigInt(body);
    }
    if (size !== undefined) {
      decoded++;
      totalDecoded += BigInt(size);
    }
    if (duration !== undefined) {
      timed++;
      totalTime += duration;
    }
    const stageTimes = record(row.timings);
    for (const field of timingFields) {
      const value = time(stageTimes?.[field]);
      if (value === undefined) continue;
      const aggregate = timings.get(field) ?? { count: 0, sum: 0 };
      aggregate.count++;
      aggregate.sum += value;
      timings.set(field, aggregate);
    }
    rows.push({
      position: index + 1,
      method,
      origin,
      status,
      duration,
      body,
      size,
    });
  }
  rows.sort(
    (a, b) =>
      (b.duration ?? -1) - (a.duration ?? -1) || a.position - b.position,
  );
  return {
    facts: [
      ["Recorded entries", String(entries.length)],
      ["Processed entries", String(rows.length)],
      ["Skipped entries", String(invalid)],
      [
        "Mean recorded duration",
        timed ? (totalTime / timed).toFixed(1) + " ms" : "Unavailable",
      ],
      [
        "Reported response body bytes",
        bodies
          ? totalBody.toLocaleString("en-US") + " across " + bodies + " entries"
          : "Unavailable",
      ],
      [
        "Reported decoded content bytes",
        decoded
          ? totalDecoded.toLocaleString("en-US") +
            " across " +
            decoded +
            " entries"
          : "Unavailable",
      ],
    ],
    tables: [
      {
        title: "Response status distribution",
        headers: ["HTTP status", "Requests"],
        rows: [...statuses]
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([status, count]) => [status, String(count)]),
      },
      {
        title: "Recorded timing stages",
        headers: ["Stage", "Entries", "Mean (ms)"],
        rows: [...timings].map(([phase, { count, sum }]) => [
          phase,
          String(count),
          (sum / count).toFixed(1),
        ]),
      },
      {
        title: "Requests by duration",
        headers: [
          "Entry",
          "Method",
          "Origin",
          "Status",
          "Time (ms)",
          "Response body bytes",
          "Decoded content bytes",
        ],
        rows: rows
          .slice(0, 120)
          .map((row) => [
            String(row.position),
            row.method,
            row.origin,
            row.status,
            row.duration?.toFixed(1) ?? "Unknown",
            String(row.body ?? "Unknown"),
            String(row.size ?? "Unknown"),
          ]),
      },
    ],
    freshness: "imported",
    source: { name: "Imported HAR" },
    warnings: [
      "Displays URL origins only. Credentials, paths, query strings, headers, cookies, and payloads are withheld.",
      "Timings and sizes come from the HAR recorder. Unknown values are excluded from totals and means.",
      ...(rows.length > 120
        ? ["Showing the first 120 requests ordered by recorded duration."]
        : []),
    ],
  };
}
