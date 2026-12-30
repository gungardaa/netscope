import { healthResponse } from "@/lib/network/diagnostics-types";

export const dynamic = "force-dynamic";

export function GET() {
  return Response.json(healthResponse, {
    headers: {
      "Cache-Control": "private, no-store, max-age=0",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
