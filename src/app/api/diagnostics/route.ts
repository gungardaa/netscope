import {
  diagnosticsInput,
  hostInformation,
  dnsResponseTest,
} from "@/lib/network/diagnostics";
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
      throw unavailable(
        "Public resolver diagnostics are awaiting deployment verification.",
      );
    const input = diagnosticsInput.safeParse(await readLookupRequest(request));
    if (!input.success)
      throw new LookupError(400, {
        code: "invalid_input",
        message: "Enter a valid diagnostic request.",
      });
    const signal = lookupDeadline(request);
    return input.data.mode === "host"
      ? reply(await hostInformation(input.data.query, signal))
      : reply(await dnsResponseTest(input.data, signal));
  } catch (error) {
    return errorReply(error, "provider");
  }
}
