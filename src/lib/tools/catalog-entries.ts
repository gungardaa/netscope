import type { ToolDefinition } from "./registry";
import { analysisEntries } from "./analysis-catalog";
import {
  securityLocalEntries,
  securityProviderEntries,
} from "./security-catalog";
import {
  websiteLatencyEnabled,
  websiteStatusEnabled,
  securityRedirectsEnabled,
  securityContactEnabled,
} from "@/lib/network/website-targets";
import {
  connectionToolEnabled,
  providerToolsEnabled,
  securityProviderToolsEnabled,
} from "@/lib/network/settings";

const ipTools = [
  [
    "I01",
    "subnet-calculator",
    "Subnet Calculator",
    "Calculate an IPv4 or IPv6 network, address range, and mask.",
    ["subnet mask", "CIDR", "IPv6"],
  ],
  [
    "I02",
    "vlsm-calculator",
    "VLSM Calculator",
    "Allocate IPv4 subnets for different host requirements.",
    ["variable length subnet mask", "subnet allocation"],
  ],
  [
    "I03",
    "wildcard-mask-converter",
    "Wildcard Mask Converter",
    "Convert a subnet mask or prefix to an IPv4 wildcard mask.",
    ["inverse mask", "CIDR"],
  ],
  [
    "I04",
    "ip-format-converter",
    "IP Format Converter",
    "Convert IP addresses between textual and numeric formats.",
    ["IPv4 mapped", "IPv6", "decimal", "hex"],
  ],
  [
    "I05",
    "cidr-aggregator",
    "CIDR Aggregator",
    "Combine overlapping and adjacent networks into an exact CIDR list.",
    ["summarize", "merge networks"],
  ],
  [
    "I06",
    "ip-range-to-cidr",
    "IP Range to CIDR",
    "Find the smallest CIDR list that covers an address range.",
    ["range", "CIDR"],
  ],
  [
    "I07",
    "cidr-overlap-containment",
    "CIDR Overlap and Containment",
    "Compare IP networks for overlap, containment, or adjacency.",
    ["overlap", "compare subnets"],
  ],
  [
    "I08",
    "ip-address-classification",
    "IP Address Classification",
    "Identify special-purpose IPv4 and IPv6 address ranges.",
    ["private IP", "IANA", "loopback"],
  ],
  [
    "I09",
    "mac-address-utility",
    "MAC Address Utility",
    "Normalize MAC address formats and inspect their address bits.",
    ["EUI-48", "MAC format", "unicast"],
  ],
] as const;

const developerTools = [
  [
    "U01",
    "password-generator",
    "Password Generator",
    "Generate a random password with your chosen character groups.",
    ["random", "password"],
  ],
  [
    "U02",
    "password-strength-guide",
    "Password Strength Guide",
    "Review password length and common weak patterns.",
    ["password feedback"],
  ],
  [
    "U03",
    "hash-generator",
    "Hash Generator",
    "Compute SHA-256, SHA-384, or SHA-512 for text or a file.",
    ["digest", "checksum"],
  ],
  [
    "U04",
    "jwt-decoder",
    "JWT Decoder",
    "Inspect the unverified header and payload of a compact JWT.",
    ["JSON Web Token", "claims"],
  ],
  [
    "U05",
    "encode-decode",
    "Encode and Decode",
    "Convert text or bytes with Base64, URL encoding, Hex, and more.",
    ["Base32", "Base64url", "HTML entities", "ROT13", "defang"],
  ],
  [
    "U06",
    "qr-code-generator",
    "QR Code Generator",
    "Turn text or a URL into a downloadable QR code.",
    ["QR", "PNG"],
  ],
  [
    "U07",
    "json-formatter-validator",
    "JSON Formatter and Validator",
    "Validate, format, or minify JSON.",
    ["JSON pretty print", "JSON lint"],
  ],
  [
    "U08",
    "text-diff",
    "Text Diff",
    "Compare two texts line by line and count changes.",
    ["diff", "compare text"],
  ],
  [
    "U09",
    "timestamp-converter",
    "Timestamp Converter",
    "Convert Unix timestamps and ISO dates across time zones.",
    ["epoch", "UTC", "date"],
  ],
  [
    "U10",
    "uuid-generator-inspector",
    "UUID Generator and Inspector",
    "Generate random version 4 UUIDs or inspect an existing UUID.",
    ["GUID", "UUID v4"],
  ],
] as const;

function localTools(
  entries: readonly (readonly [
    string,
    string,
    string,
    string,
    readonly string[],
  ])[],
  category: ToolDefinition["category"],
  loadWorkspace: NonNullable<ToolDefinition["loadWorkspace"]>,
): ToolDefinition[] {
  return entries.map(([id, slug, title, description, aliases]) => ({
    id,
    slug,
    title,
    description,
    aliases,
    category,
    loadWorkspace,
    modes: [
      {
        id: "local",
        label: "Browser",
        method: "local",
        availability: "available",
      },
    ],
  }));
}

const dnsTools = [
  [
    "D01",
    "dns-lookup",
    "DNS Lookup",
    "Look up public DNS records and review resolver response details.",
    ["DNS record", "TTL", "DoH"],
  ],
  [
    "D02",
    "domain-dns-overview",
    "Domain DNS Overview",
    "Check eight common record types for one DNS name.",
    ["domain records", "MX", "TXT"],
  ],
  [
    "D03",
    "dns-resolver-comparison",
    "DNS Resolver Comparison",
    "Compare the answers Cloudflare and Google Public DNS return.",
    ["resolver comparison", "DNS cache"],
  ],
  [
    "D04",
    "rdap-registration-lookup",
    "RDAP Registration Lookup",
    "Look up registration metadata for supported domains and public IPs.",
    ["WHOIS", "domain registration", "IP allocation"],
  ],
  [
    "D05",
    "reverse-dns",
    "Reverse DNS",
    "Look up public PTR records for an IPv4 or IPv6 address.",
    ["PTR", "reverse lookup", "ip6.arpa"],
  ],
] as const;

const diagnostics: ToolDefinition[] = [
  {
    id: "N01",
    slug: "host-information",
    title: "Host Information",
    description:
      "Review public address records, reverse DNS, and supported IP allocation data.",
    category: "network",
    aliases: ["host lookup", "DNS", "RDAP"],
    loadWorkspace: () => import("@/components/network-workspace"),
    modes: [
      {
        id: "provider",
        label: "Public lookup",
        method: "provider",
        availability: providerToolsEnabled ? "available" : "unavailable",
      },
    ],
  },
  {
    id: "N02",
    slug: "http-status-check",
    title: "HTTP Status Check",
    description: "Observe the HTTP response from an approved website endpoint.",
    category: "network",
    aliases: ["HTTP status", "redirect"],
    loadWorkspace: () => import("@/components/network-workspace"),
    modes: [
      {
        id: "server",
        label: "Approved HTTP target",
        method: "server",
        availability: websiteStatusEnabled ? "available" : "unavailable",
      },
    ],
  },
  {
    id: "N03",
    slug: "http-latency",
    title: "HTTP Latency",
    description: "Measure HTTP response time for an approved HTTPS endpoint.",
    category: "network",
    aliases: ["HTTPS timing", "latency"],
    loadWorkspace: () => import("@/components/network-workspace"),
    modes: [
      {
        id: "server",
        label: "Approved HTTPS target",
        method: "server",
        availability: websiteLatencyEnabled ? "available" : "unavailable",
      },
    ],
  },
  {
    id: "N04",
    slug: "dns-response-test",
    title: "DNS Response Test",
    description: "Time a few HTTPS queries to a selected public DNS resolver.",
    category: "network",
    aliases: ["DNS timing", "resolver response"],
    loadWorkspace: () => import("@/components/network-workspace"),
    modes: [
      {
        id: "provider",
        label: "Public resolver timing",
        method: "provider",
        availability: providerToolsEnabled ? "available" : "unavailable",
      },
    ],
  },
  {
    id: "N05",
    slug: "connection-diagnostics",
    title: "Connection Diagnostics",
    description: "Check how this browser reaches the NetScope server.",
    category: "network",
    aliases: ["connectivity", "browser timing"],
    loadWorkspace: () => import("@/components/network-workspace"),
    modes: [
      {
        id: "browser",
        label: "NetScope health",
        method: "browser-request",
        availability: "available",
      },
    ],
  },
  {
    id: "N06",
    slug: "traceroute-visualizer",
    title: "Traceroute Visualizer",
    description:
      "Read the hops and timings in a traceroute report you already have.",
    category: "network",
    aliases: ["tracert", "hop diagram"],
    loadWorkspace: () => import("@/components/traceroute-workspace"),
    modes: [
      {
        id: "local",
        label: "Local import",
        method: "local",
        availability: "available",
      },
    ],
  },
];

const onlineTools: ToolDefinition[] = dnsTools.map(
  ([id, slug, title, description, aliases]) => ({
    id,
    slug,
    title,
    description,
    aliases,
    category: "dns",
    loadWorkspace: () => import("@/components/network-workspace"),
    modes: [
      {
        id: "provider",
        label: "Public lookup",
        method: "provider",
        availability: providerToolsEnabled ? "available" : "unavailable",
      },
    ],
  }),
);
onlineTools.push({
  id: "D08",
  slug: "public-ip-information",
  title: "Public IP Information",
  description: "See the public IP address Vercel observes for your connection.",
  category: "dns",
  aliases: ["my ip", "connection"],
  loadWorkspace: () => import("@/components/network-workspace"),
  modes: [
    {
      id: "server",
      label: "Vercel observation",
      method: "server",
      availability: connectionToolEnabled ? "available" : "unavailable",
    },
  ],
});

export const toolRegistry: readonly ToolDefinition[] = [
  ...localTools(
    [
      [
        "S16",
        "defensive-report-builder",
        "Defensive Report Builder",
        "Build a report from saved check summaries and export it to share.",
        ["report", "history", "Markdown", "print"],
      ],
    ],
    "security",
    () => import("@/components/report-workspace"),
  ),
  ...localTools(
    analysisEntries,
    "analysis",
    () => import("@/components/analysis-workspace"),
  ),
  ...localTools(ipTools, "ip", () => import("@/components/ip-workspace")),
  ...localTools(
    developerTools,
    "utilities",
    () => import("@/components/utility-workspace"),
  ),
  ...onlineTools,
  ...diagnostics,
  ...localTools(
    securityLocalEntries,
    "security",
    () => import("@/components/security-workspace"),
  ),
  ...securityProviderEntries.map(
    ([id, slug, title, description, aliases]): ToolDefinition => ({
      id,
      slug,
      title,
      description,
      aliases,
      category: "security",
      loadWorkspace: () => import("@/components/security-lookup-workspace"),
      modes: [
        {
          id: "provider",
          label: "Public lookup",
          method: "provider",
          availability: securityProviderToolsEnabled
            ? "available"
            : "unavailable",
        },
      ],
    }),
  ),
  {
    id: "S05",
    slug: "https-redirect-inspector",
    title: "HTTPS and Redirect Inspector",
    description:
      "Follow a short chain of HTTP responses across approved endpoints.",
    aliases: ["HTTP redirect"],
    category: "security",
    loadWorkspace: () => import("@/components/security-lookup-workspace"),
    modes: [
      {
        id: "server",
        label: "Approved HTTP target",
        method: "server",
        availability: securityRedirectsEnabled ? "available" : "unavailable",
      },
    ],
  },
  {
    id: "S08",
    slug: "security-contact-policy",
    title: "Security Contact and Policy",
    description:
      "Check security.txt at the standard path on an approved HTTPS domain.",
    aliases: ["security.txt", "security contact"],
    category: "security",
    loadWorkspace: () => import("@/components/security-lookup-workspace"),
    modes: [
      {
        id: "server",
        label: "Approved HTTPS target",
        method: "server",
        availability: securityContactEnabled ? "available" : "unavailable",
      },
    ],
  },
];
