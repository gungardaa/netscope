"use client";

import { LocalWorkspace, fieldText, type LocalTool } from "./local-workspace";
import { parseTrace, readTraceFile, traceLimit } from "@/lib/local/traceroute";

const tool: LocalTool = {
  fields: [
    {
      name: "trace",
      label: "Traceroute output",
      kind: "textarea",
      maxLength: traceLimit,
      hint: "Paste Windows tracert or Linux/macOS traceroute output from an authorized system.",
    },
    {
      name: "file",
      label: "Traceroute text file",
      kind: "file",
      hint: "Limit 64 KiB. A selected file takes precedence over pasted text.",
    },
  ],
  async run(form) {
    const file = form.get("file");
    const hasFile = file instanceof File && file.name !== "";
    if (hasFile && file.size > traceLimit)
      throw new Error("Choose a traceroute file of 64 KiB or less.");
    const trace = parseTrace(
      hasFile
        ? readTraceFile(await file.arrayBuffer())
        : fieldText(form, "trace"),
    );
    const families = [...new Set(trace.hops.flatMap((hop) => hop.families))];
    return {
      freshness: "imported",
      source: {
        name: hasFile ? "Local traceroute file" : "Pasted traceroute text",
      },
      facts: [
        ["Report format", trace.format],
        ["Imported hop rows", String(trace.hops.length)],
        ["Address families", families.join(", ") || "No addresses reported"],
      ],
      orderedSteps: trace.hops.map((hop) => ({
        label:
          "Hop " +
          hop.number +
          " · " +
          (hop.addresses.join(", ") || "Address not reported"),
        detail: hop.probes
          .map((probe) => (probe === "*" ? "No reply" : probe))
          .join(" · "),
      })),
      warnings: [
        "Probe times come from the imported report. Each time is measured from the original sender to that hop.",
        ...(trace.skipped
          ? [trace.skipped + " numbered rows could not be parsed."]
          : []),
      ],
    };
  },
};

export default function TracerouteWorkspace() {
  return <LocalWorkspace tool={tool} />;
}
