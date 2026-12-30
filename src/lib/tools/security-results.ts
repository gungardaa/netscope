import type { Finding } from "@/lib/local/security-headers";
import type { ToolResult } from "./results";

export const ecosystems = [
  "npm",
  "PyPI",
  "Go",
  "crates.io",
  "Maven",
  "NuGet",
  "RubyGems",
  "Packagist",
] as const;
export type Ecosystem = (typeof ecosystems)[number];
export type SecurityData = {
  facts?: [string, string][];
  findings?: Finding[];
  table?: { headers: string[]; rows: string[][] };
  links?: { label: string; url: string }[];
};
export type SecurityResult = ToolResult<SecurityData>;
