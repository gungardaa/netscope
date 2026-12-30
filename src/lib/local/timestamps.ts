const dateLimit = 8640000000000000n;

export function timestampMs(input: string, unit: string): number {
  const text = input.trim();
  if (unit === "iso") {
    const match =
      /^(\d{4}|[+-]\d{6})-(\d\d)-(\d\d)(?:T([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d)(?:\.\d{1,3})?)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d))?$/.exec(
        text,
      );
    if (!match)
      throw new Error(
        "Use an ISO date or a time with Z or an explicit offset, such as 2024-03-10T01:30:00-05:00.",
      );
    const [, year, month, day] = match;
    const result = Date.parse(text);
    const calendarDate = new Date(0);
    calendarDate.setUTCFullYear(Number(year), Number(month) - 1, Number(day));
    if (
      !Number.isFinite(result) ||
      calendarDate.getUTCMonth() !== Number(month) - 1 ||
      calendarDate.getUTCDate() !== Number(day)
    ) {
      throw new Error("Enter a valid calendar date and time.");
    }
    return result;
  }
  const parts = /^([+-]?)(\d{1,19})(?:\.(\d{1,3}))?$/.exec(text);
  if (!parts || (unit === "ms" && parts[3]))
    throw new Error(
      unit === "ms"
        ? "Enter whole Unix milliseconds."
        : "Enter Unix seconds with up to three decimal places.",
    );
  const [, sign, whole, fraction = ""] = parts;
  const milliseconds =
    unit === "ms"
      ? BigInt(whole)
      : BigInt(whole) * 1000n + BigInt(fraction.padEnd(3, "0"));
  if (milliseconds > dateLimit)
    throw new Error("The timestamp is outside the supported date range.");
  return Number(sign === "-" ? -milliseconds : milliseconds);
}

export function describeTime(input: string, unit: string, zone: string) {
  const milliseconds = timestampMs(input, unit);
  const date = new Date(milliseconds);
  let format: Intl.DateTimeFormat;
  try {
    format = new Intl.DateTimeFormat("en-GB", {
      timeZone: zone.trim() || undefined,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      era: "short",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      fractionalSecondDigits: 3,
      hourCycle: "h23",
      timeZoneName: "longOffset",
    });
  } catch {
    throw new Error(
      "Enter a time zone such as UTC, Europe/London, or Asia/Jakarta.",
    );
  }
  const absolute = Math.abs(milliseconds);
  const fraction = absolute % 1000;
  const seconds =
    (milliseconds < 0 ? "-" : "") +
    Math.floor(absolute / 1000) +
    (fraction
      ? "." + String(fraction).padStart(3, "0").replace(/0+$/, "")
      : "");
  return {
    milliseconds: String(milliseconds),
    seconds,
    utc: date.toISOString(),
    local: format.format(date),
    zone: format.resolvedOptions().timeZone,
  };
}
