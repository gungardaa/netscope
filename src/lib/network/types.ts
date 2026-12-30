import type { ToolError, ToolResult } from "@/lib/tools/results";

export const recordTypes = {
  A: 1,
  AAAA: 28,
  MX: 15,
  TXT: 16,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  CAA: 257,
  PTR: 12,
  SRV: 33,
  HTTPS: 65,
  DS: 43,
  DNSKEY: 48,
} as const;
export type RecordType = keyof typeof recordTypes;
export const resolvers = {
  cloudflare: {
    name: "Cloudflare 1.1.1.1",
    url: "https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/",
  },
  google: {
    name: "Google Public DNS",
    url: "https://developers.google.com/speed/public-dns/docs/doh/json",
  },
} as const;
export type Resolver = keyof typeof resolvers;
export type DnsRecord = {
  name: string;
  type: number;
  ttl: number;
  value: string;
};
export type DnsObservation = {
  query: { name: string; type: RecordType; resolver: Resolver };
  observedAt: string;
} & (
  | { state: "failed"; error: ToolError; responseCode?: string }
  | {
      state: "answer" | "empty" | "nxdomain" | "truncated";
      responseCode: string;
      flags: {
        authenticated?: boolean;
        checkingDisabled?: boolean;
        truncated?: boolean;
      };
      records: DnsRecord[];
    }
);
export type DnsResult = ToolResult<{ observations: DnsObservation[] }>;

export type RegistrationRecord = {
  fields: { label: string; value: string }[];
  events: { action: string; date: string }[];
  statuses: string[];
  nameservers: string[];
};
export type RdapResult = ToolResult<{
  kind: "domain" | "ip";
  query: string;
  record: RegistrationRecord | null;
}>;
export type ConnectionResult = ToolResult<{
  ip: string;
  family: "IPv4" | "IPv6";
}>;
