import { isIP } from "node:net";
import { normalizeDomain } from "./input";
import { providerToolsEnabled } from "./settings";

export function canonicalWebsiteUrl(input: string): URL | null {
  const text = input.trim();
  if (
    !/^https?:\/\/[^/?#]+/i.test(text) ||
    text.length > 2048 ||
    /[\\?#\p{Cc}\p{White_Space}]/u.test(text)
  )
    return null;
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return null;
  }
  const hostname = url.hostname;
  const literal = hostname.replace(/^\[|\]$/g, "");
  if (
    url.username ||
    url.password ||
    url.port ||
    isIP(literal) ||
    normalizeDomain(hostname) !== hostname ||
    !hostname.includes(".") ||
    /(?:^|\.)(?:localhost|local|internal|test|invalid|example|onion)$/.test(
      hostname,
    ) ||
    /(?:^|\.)home\.arpa$/.test(hostname)
  )
    return null;
  return url;
}

const approvedWebsiteUrls = new Set(
  (process.env.NETSCOPE_APPROVED_WEBSITE_URLS ?? "")
    .split(/\r?\n/)
    .slice(0, 16)
    .flatMap((line) => {
      const url = canonicalWebsiteUrl(line);
      return url ? [url.href] : [];
    }),
);
const configured =
  providerToolsEnabled && process.env.NETSCOPE_ENABLE_WEBSITE_TOOLS === "1";
export const websiteStatusEnabled = configured && approvedWebsiteUrls.size > 0;
export const websiteLatencyEnabled =
  configured &&
  [...approvedWebsiteUrls].some((url) => url.startsWith("https:"));
export const securityRedirectsEnabled =
  websiteStatusEnabled &&
  process.env.NETSCOPE_ENABLE_SECURITY_WEBSITE_TOOLS === "1";
export const securityContactEnabled =
  securityRedirectsEnabled &&
  [...approvedWebsiteUrls].some((entry) => {
    const url = new URL(entry);
    return (
      url.protocol === "https:" && url.pathname === "/.well-known/security.txt"
    );
  });
export { approvedWebsiteUrls };
