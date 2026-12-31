import { afterEach, describe, expect, it, vi } from "vitest";
import { getAvailableTools, type ToolDefinition } from "@/lib/tools/registry";
import { relatedToolsFor } from "@/lib/tools/related";
import { fixtureTool } from "../fixtures/tool-registry";
import { toolSlugSchema } from "@/lib/validation/tool-slug";

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
});

describe("public tool registry", () => {
  it("publishes only implemented entries with an available mode", () => {
    const entries: ToolDefinition[] = [
      {
        ...fixtureTool,
        id: "I02",
        slug: "unimplemented-tool",
        loadWorkspace: undefined,
      },
      {
        ...fixtureTool,
        id: "N07",
        slug: "disabled-tool",
        modes: fixtureTool.modes.filter(
          (mode) => mode.availability === "unavailable",
        ),
      },
      fixtureTool,
    ];

    expect(getAvailableTools(entries).map((tool) => tool.slug)).toEqual([
      "subnet-calculator",
    ]);
  });

  it("withholds unavailable modes without changing the source entry", () => {
    expect(
      getAvailableTools([fixtureTool])[0]?.modes.map((mode) => mode.id),
    ).toEqual(["local"]);
    expect(fixtureTool.modes).toHaveLength(2);
  });

  it("has unique IDs and valid unique routes across available and gated tools", async () => {
    const { toolRegistry } = await import("@/lib/tools/catalog-entries");
    expect(new Set(toolRegistry.map(({ id }) => id)).size).toBe(
      toolRegistry.length,
    );
    expect(new Set(toolRegistry.map(({ slug }) => slug)).size).toBe(
      toolRegistry.length,
    );
    for (const entry of toolRegistry) {
      expect(toolSlugSchema.safeParse(entry.slug).success, entry.id).toBe(true);
      expect(entry.modes.length, entry.id).toBeGreaterThan(0);
    }
  });

  it.each([
    {
      network: "0",
      security: "0",
      size: 41,
      providerEnabled: false,
      cve: false,
    },
    {
      network: "0",
      security: "1",
      size: 41,
      providerEnabled: false,
      cve: false,
    },
    {
      network: "1",
      security: "0",
      size: 49,
      providerEnabled: true,
      cve: false,
    },
    { network: "1", security: "1", size: 54, providerEnabled: true, cve: true },
  ])(
    "honors Vercel catalogue gates when network=$network and security=$security",
    async ({ network, security, size, providerEnabled, cve }) => {
      vi.stubEnv("VERCEL", "1");
      vi.stubEnv("NETSCOPE_ENABLE_NETWORK_TOOLS", network);
      vi.stubEnv("NETSCOPE_ENABLE_SECURITY_PROVIDER_TOOLS", security);
      vi.stubEnv("NETSCOPE_ENABLE_WEBSITE_TOOLS", "0");
      vi.stubEnv("NETSCOPE_ENABLE_SECURITY_WEBSITE_TOOLS", "0");
      const { toolRegistry } = await import("@/lib/tools/catalog-entries");
      const availableTools = getAvailableTools(toolRegistry);
      const slugs = availableTools.map(({ slug }) => slug);
      const { default: sitemap } = await import("@/app/sitemap");
      const sitemapTools = sitemap()
        .map(({ url }) => new URL(url).pathname)
        .filter((path) => path.startsWith("/tools/"));
      expect(sitemapTools).toEqual(slugs.map((slug) => `/tools/${slug}`));
      expect(slugs).toHaveLength(size);
      expect(slugs.includes("dns-lookup")).toBe(providerEnabled);
      expect(slugs.includes("public-ip-information")).toBe(providerEnabled);
      expect(slugs.includes("cve-lookup")).toBe(cve);
      expect(slugs).toContain("defensive-report-builder");
      expect(slugs).not.toContain("https-redirect-inspector");
      expect(slugs).not.toContain("tls-connection-inspector");
      const related = relatedToolsFor("dns-lookup", availableTools).map(
        ({ slug }) => slug,
      );
      expect(related.includes("email-security-records")).toBe(cve);
      expect(related).not.toContain("dns-lookup");
    },
  );
});
