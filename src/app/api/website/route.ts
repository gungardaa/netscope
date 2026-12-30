import { z } from "zod";
import { observeWebsite } from "@/lib/network/website";
import {
  approvedWebsiteUrls,
  websiteStatusEnabled,
  websiteLatencyEnabled,
} from "@/lib/network/website-targets";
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

const input = z.strictObject({
  mode: z.enum(["status", "latency"]),
  url: z.string().trim().min(1).max(2048),
});

export async function POST(request: Request) {
  try {
    if (!websiteStatusEnabled)
      throw unavailable(
        "HTTP diagnostics are awaiting authorized targets and preview verification.",
      );
    const parsed = input.safeParse(await readLookupRequest(request));
    if (!parsed.success)
      throw new LookupError(400, {
        code: "invalid_input",
        message: "Enter an approved website URL.",
      });
    if (parsed.data.mode === "latency" && !websiteLatencyEnabled)
      throw unavailable("HTTPS timing requires an approved HTTPS target.");
    return reply(
      await observeWebsite(
        parsed.data.url,
        parsed.data.mode,
        approvedWebsiteUrls,
        lookupDeadline(request),
      ),
    );
  } catch (error) {
    return errorReply(error, "server");
  }
}
