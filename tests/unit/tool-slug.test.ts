import { describe, expect, it } from "vitest";
import { toolSlugSchema } from "@/lib/validation/tool-slug";

describe("tool slug validation", () => {
  it.each(["subnet-calculator", "ipv6-connectivity", "a".repeat(80)])(
    "accepts a canonical slug %s",
    (value) => expect(toolSlugSchema.safeParse(value).success).toBe(true),
  );

  it.each([
    "",
    "IPv6",
    "dns--lookup",
    "dns/lookup",
    " dns",
    "dns\n",
    "a".repeat(81),
  ])("rejects a malformed slug %j", (value) =>
    expect(toolSlugSchema.safeParse(value).success).toBe(false),
  );
});
