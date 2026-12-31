import type { ToolDefinition } from "./registry";

const relatedGroups: readonly (readonly string[])[] = [
  [
    "dns-lookup",
    "domain-dns-overview",
    "email-security-records",
    "dns-security-hygiene",
  ],
  [
    "security-headers",
    "cookie-flag-inspector",
    "certificate-expiry",
    "defensive-report-builder",
  ],
  ["pcap-analyzer", "packet-frame-decoder", "hex-viewer"],
  [
    "subnet-calculator",
    "vlsm-calculator",
    "ip-range-to-cidr",
    "cidr-overlap-containment",
  ],
];

export function relatedToolsFor(
  slug: string,
  availableTools: readonly ToolDefinition[],
) {
  const group = relatedGroups.find((candidates) => candidates.includes(slug));
  return (group ?? [])
    .filter((candidate) => candidate !== slug)
    .flatMap((candidate) =>
      availableTools.filter((tool) => tool.slug === candidate),
    );
}
