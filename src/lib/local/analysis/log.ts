import type { LocalOutput } from "@/components/local-workspace";
import type { LogLevel } from "./jobs";
import { record } from "./har";
import { redactText } from "./text";

type Event = {
  line: number;
  format: "Access" | "JSON Lines" | "Timestamped text" | "Plain text";
  time?: number;
  level: Exclude<LogLevel, "All">;
  message: string;
};

const levels = new Map<string, Event["level"]>([
  ["fatal", "Error"],
  ["critical", "Error"],
  ["error", "Error"],
  ["err", "Error"],
  ["panic", "Error"],
  ["warn", "Warning"],
  ["warning", "Warning"],
  ["info", "Info"],
  ["notice", "Info"],
  ["information", "Info"],
  ["debug", "Debug"],
  ["trace", "Debug"],
]);
const timestamp =
  /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})/i;
const severity =
  /^\W*(ERROR|FATAL|CRITICAL|WARN(?:ING)?|NOTICE|INFO|DEBUG|TRACE)\b[\s:\]-]*/i;
const access =
  /^[^\s]+ \S+ \S+ \[([^\]\r\n]{1,48})\] "([A-Z]{1,16}) ([^"\r\n]{1,8192}) HTTP\/\d(?:\.\d)?" ([1-5]\d{2}) (?:\d+|-)(?:\s|$)/;
const months = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
];

function timeValue(value: unknown) {
  if (typeof value !== "string" || !timestamp.test(value)) return undefined;
  const parse = Date.parse(value);
  return Number.isFinite(parse) ? parse : undefined;
}

function accessTime(value: string) {
  const match =
    /^(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{4})$/.exec(
      value,
    );
  if (!match) return undefined;
  const month = months.indexOf(match[2]) + 1;
  if (!month) return undefined;
  return timeValue(
    match[3] +
      "-" +
      String(month).padStart(2, "0") +
      "-" +
      match[1] +
      "T" +
      match[4] +
      match[5],
  );
}

function parseLine(text: string, line: number): Event {
  if (text.startsWith("{")) {
    try {
      const item = record(JSON.parse(text));
      if (item) {
        const message = item.message ?? item.msg ?? item.event;
        const level = item.level ?? item.severity;
        return {
          line,
          format: "JSON Lines",
          time: timeValue(item.timestamp ?? item.time ?? item["@timestamp"]),
          level:
            typeof level === "string"
              ? (levels.get(level.toLowerCase()) ?? "Unknown")
              : "Unknown",
          message:
            typeof message === "string"
              ? redactText(message.slice(0, 16000))
              : "No supported message field.",
        };
      }
    } catch {
      // Retain an invalid JSON line as unstructured text.
    }
  }

  const request = access.exec(text);
  if (request) {
    const status = Number(request[4]);
    return {
      line,
      format: "Access",
      time: accessTime(request[1]),
      level: status >= 500 ? "Error" : status >= 400 ? "Warning" : "Info",
      message: request[2] + " " + redactText(request[3]) + " · HTTP " + status,
    };
  }

  const date = text.match(timestamp)?.[0];
  const lineTime = timeValue(date);
  const remainder = date ? text.slice(date.length) : text;
  const marker = severity.exec(remainder);
  return {
    line,
    format: lineTime === undefined ? "Plain text" : "Timestamped text",
    time: lineTime,
    level: marker
      ? (levels.get(marker[1].toLowerCase()) ?? "Unknown")
      : "Unknown",
    message: redactText(remainder.slice(marker?.[0].length ?? 0).trim()),
  };
}

export function inspectLog(
  text: string,
  level: LogLevel,
  filter: string,
): LocalOutput {
  if (!text.trim())
    throw new Error("Enter log text or choose a nonempty UTF-8 log.");
  const lines = text.split(/\r\n|\r|\n/);
  if (lines.length > 50001)
    throw new Error("Use a log with at most 50,000 lines.");
  const examples: string[][] = [];
  const formats = new Map<string, number>();
  const severities = new Map<string, number>();
  const repeated = new Map<string, { count: number; first: number }>();
  const needle = filter.trim().toLowerCase();
  let matched = 0;
  let events = 0;
  let skipped = 0;
  let timed = 0;
  let earliest = Infinity;
  let latest = -Infinity;
  for (const [index, raw] of lines.entries()) {
    const line = raw.trim();
    if (!line) continue;
    if (line.length > 16384) {
      skipped++;
      continue;
    }
    const event = parseLine(line, index + 1);
    events++;
    formats.set(event.format, (formats.get(event.format) ?? 0) + 1);
    severities.set(event.level, (severities.get(event.level) ?? 0) + 1);
    if (event.time !== undefined) {
      timed++;
      earliest = Math.min(earliest, event.time);
      latest = Math.max(latest, event.time);
    }
    if (level !== "All" && event.level !== level) continue;
    if (needle && !event.message.toLowerCase().includes(needle)) continue;
    matched++;
    const message = event.message.slice(0, 360);
    const key = event.level + " · " + message;
    const prior = repeated.get(key);
    if (prior) prior.count++;
    else repeated.set(key, { count: 1, first: event.line });
    if (examples.length < 120)
      examples.push([
        String(event.line),
        event.time === undefined
          ? "Unavailable"
          : new Date(event.time).toISOString(),
        event.format,
        event.level,
        message,
      ]);
  }
  const plain = formats.get("Plain text") ?? 0;
  return {
    facts: [
      ["Events read", String(events)],
      ["Structured or timestamped events", String(events - plain)],
      ["Plain-text events", String(plain)],
      ["Events with a timestamp", String(timed)],
      ["Skipped long lines", String(skipped)],
      ["Filter matches", String(matched)],
      [
        "First timestamp (UTC)",
        timed ? new Date(earliest).toISOString() : "Unavailable",
      ],
      [
        "Last timestamp (UTC)",
        timed ? new Date(latest).toISOString() : "Unavailable",
      ],
    ],
    tables: [
      {
        title: "Format coverage",
        headers: ["Format", "Events"],
        rows: Array.from(formats, ([format, count]) => [format, String(count)]),
      },
      {
        title: "Severity distribution",
        headers: ["Severity", "Events"],
        rows: Array.from(severities, ([severity, count]) => [
          severity,
          String(count),
        ]),
      },
      {
        title: "Repeated filtered messages",
        headers: ["Message preview", "Count", "First line"],
        rows: [...repeated]
          .filter(([, item]) => item.count > 1)
          .sort((a, b) => b[1].count - a[1].count)
          .slice(0, 15)
          .map(([message, { count, first }]) => [
            message,
            String(count),
            String(first),
          ]),
      },
      {
        title: "Filtered examples",
        headers: [
          "Line",
          "Time (UTC)",
          "Format",
          "Severity",
          "Message preview",
        ],
        rows: examples,
      },
    ],
    freshness: "imported",
    warnings: [
      "Coverage and severity describe all read events. Filters apply to examples and repeated previews.",
      "Common credential patterns are withheld. Log formats can contain other sensitive text.",
      ...(matched > examples.length
        ? ["The first 120 matching examples are shown."]
        : []),
    ],
  };
}
