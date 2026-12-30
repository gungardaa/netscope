import { normalizePublicIp } from "@/lib/network/input";
import { connectionToolEnabled } from "@/lib/network/settings";
import {
  errorReply,
  reply,
  unavailable,
  verifySameOrigin,
} from "@/lib/network/transport";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  try {
    verifySameOrigin(request);
    if (!connectionToolEnabled)
      throw unavailable(
        "Public IP observation requires an enabled Vercel deployment.",
      );
    const data = normalizePublicIp(
      request.headers.get("x-vercel-forwarded-for") ?? "",
    );
    if (!data)
      throw unavailable(
        "Vercel did not provide a usable public IP address for this connection.",
      );
    const observedAt = new Date().toISOString();
    return reply({
      status: "success",
      method: "server",
      freshness: "observed",
      observedAt,
      data,
      sources: [
        {
          name: "Vercel request headers",
          url: "https://vercel.com/docs/headers/request-headers",
          observedAt,
        },
      ],
      warnings: [
        "This address belongs to the connection Vercel observed. It may be shared with other devices or reflect a proxy or VPN.",
      ],
    });
  } catch (error) {
    return errorReply(error, "server");
  }
}
