import { rdapInput } from "@/lib/network/input";
import { lookupRegistration } from "@/lib/network/rdap";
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
      throw unavailable("RDAP lookups are awaiting deployment verification.");
    const input = rdapInput.safeParse(await readLookupRequest(request));
    if (!input.success)
      throw new LookupError(400, {
        code: "invalid_input",
        message:
          input.error.issues[0].code === "custom"
            ? input.error.issues[0].message
            : "Enter a registered domain name or a public IP address.",
      });
    return reply(await lookupRegistration(input.data, lookupDeadline(request)));
  } catch (error) {
    return errorReply(error, "provider");
  }
}
