import {
  advisoryInput,
  lookupSecurityAdvisory,
} from "@/lib/network/security-advisories";
import {
  dnsSecurityInput,
  reviewDnsSecurity,
} from "@/lib/network/security-dns";
import { securityProviderToolsEnabled } from "@/lib/network/settings";
import {
  errorReply,
  LookupError,
  lookupDeadline,
  readLookupRequest,
  reply,
  unavailable,
} from "@/lib/network/transport";

export const runtime = "nodejs";
export const maxDuration = 10;

export async function POST(request: Request) {
  try {
    if (!securityProviderToolsEnabled)
      throw unavailable(
        "Public security lookups are awaiting deployment verification.",
      );
    const body = await readLookupRequest(request);
    const dns = dnsSecurityInput.safeParse(body);
    const signal = lookupDeadline(request);
    if (dns.success) return reply(await reviewDnsSecurity(dns.data, signal));
    const advisory = advisoryInput.safeParse(body);
    if (advisory.success)
      return reply(await lookupSecurityAdvisory(advisory.data, signal));
    throw new LookupError(400, {
      code: "invalid_input",
      message:
        "Enter a public domain, an exact CVE ID, or an exact package version.",
    });
  } catch (error) {
    return errorReply(error, "provider");
  }
}
