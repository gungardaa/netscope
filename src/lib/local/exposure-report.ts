const MAX_REPORT = 1024 * 1024;

export function readExposureReport(input: string) {
  if (!input.trim() || input.length > MAX_REPORT)
    throw new Error("Choose an Nmap XML export of up to 1 MiB.");
  const safeXml = input.replace(/<!DOCTYPE\s+nmaprun\s*>/i, "");
  if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(safeXml))
    throw new Error("The report contains an unsupported XML declaration.");
  const document = new DOMParser().parseFromString(safeXml, "application/xml");
  const root = document.documentElement;
  if (
    root.localName !== "nmaprun" ||
    root.namespaceURI ||
    document.getElementsByTagName("parsererror").length
  )
    throw new Error("Use a well-formed Nmap XML report.");
  const hosts = Array.from(root.children).filter(
    (item) => item.tagName === "host",
  );
  if (hosts.length > 2000)
    throw new Error("Use a report with at most 2,000 hosts.");
  const services = new Map<string, number>();
  let total = 0;
  for (const host of hosts) {
    for (const port of host.querySelectorAll(":scope > ports > port")) {
      const transport = port.getAttribute("protocol") ?? "";
      const number = port.getAttribute("portid") ?? "";
      if (
        !["tcp", "udp", "sctp", "ip"].includes(transport) ||
        !/^\d{1,5}$/.test(number) ||
        Number(number) > 65535
      )
        continue;
      const state =
        port.querySelector(":scope > state")?.getAttribute("state") ??
        "unknown";
      const knownState =
        /^(open|closed|filtered|unfiltered|open\|filtered|closed\|filtered)$/.test(
          state,
        )
          ? state
          : "unknown";
      const service =
        port.querySelector(":scope > service")?.getAttribute("name") ?? "";
      const safeName = /^[a-z0-9][a-z0-9_-]{0,39}$/i.test(service)
        ? service
        : "Unspecified";
      const key = [
        transport,
        String(Number(number)),
        knownState,
        safeName,
      ].join("\t");
      services.set(key, (services.get(key) ?? 0) + 1);
      total++;
    }
  }
  const stamp = root.getAttribute("start") ?? "";
  const time = /^\d{1,10}$/.test(stamp)
    ? new Date(Number(stamp) * 1000).toISOString()
    : undefined;
  return {
    facts: [
      ["Hosts in report", String(hosts.length)],
      ["Explicit service records", String(total)],
      ["Distinct rows", String(services.size)],
    ] as const,
    table: {
      headers: [
        "Protocol",
        "Port",
        "Reported state",
        "Reported service",
        "Count",
      ],
      rows: [...services]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 200)
        .map(([key, count]) => [...key.split("\t"), String(count)]),
    },
    source: { name: "Imported Nmap XML report", observedAt: time },
    freshness: "imported" as const,
    warnings: [
      "Only explicitly listed port records are summarized. Script results, host identifiers, and grouped port counts are skipped.",
      ...(services.size > 200
        ? ["Showing 200 of the most frequent rows."]
        : []),
    ],
  };
}
