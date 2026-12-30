import { dnsInput } from "@/lib/network/input";
import { lookupDns } from "@/lib/network/dns";
import { providerToolsEnabled } from "@/lib/network/settings";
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
    if (!providerToolsEnabled)
      throw unavailable("DNS lookups are awaiting deployment verification.");
    const input = dnsInput.safeParse(await readLookupRequest(request));
    if (!input.success)
      throw new LookupError(400, {
        code: "invalid_input",
        message:
          input.error.issues[0].code === "custom"
            ? input.error.issues[0].message
            : "Choose a supported DNS operation, name, and record type.",
      });
    const { result, status } = await lookupDns(
      input.data,
      lookupDeadline(request),
    );
    return reply(result, status);
  } catch (error) {
    return errorReply(error, "provider");
  }
}
