import type { ToolError, ToolResult } from "@/lib/tools/results";
import type { DnsObservation, RdapResult } from "./types";

export const healthResponse = { service: "netscope", status: "ok" } as const;

export type HostData = {
  host: string;
  observations: DnsObservation[];
  registration?: RdapResult;
};
export type DnsTimingData = {
  kind: "dns-timing";
  observationPoint: string;
  attempts: { elapsedMs: number; observation: DnsObservation }[];
};
export type BrowserDiagnostic = {
  kind: "health";
  observationPoint: string;
  elapsedMs: number;
  statusCode: number;
  confirmed: boolean;
};
export type WebsiteSample = {
  url: string;
  elapsedMs: number;
  redirects: number;
  hops?: { url: string; statusCode: number }[];
  statusCode?: number;
  note?: string;
  error?: ToolError;
};
export type WebsiteData = {
  kind: "website";
  observationPoint: string;
  attempts: WebsiteSample[];
};

export type HostResult = ToolResult<HostData>;
export type DnsTimingResult = ToolResult<DnsTimingData>;
export type BrowserResult = ToolResult<BrowserDiagnostic>;
export type WebsiteResult = ToolResult<WebsiteData>;

export function timeSummary(values: number[]) {
  const ordered = [...values].sort((a, b) => a - b);
  if (!ordered.length) return null;
  const mid = Math.floor(ordered.length / 2);
  return {
    minimum: ordered[0],
    median:
      ordered.length % 2 ? ordered[mid] : (ordered[mid - 1] + ordered[mid]) / 2,
    maximum: ordered[ordered.length - 1],
  };
}
