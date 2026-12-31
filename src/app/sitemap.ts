import type { MetadataRoute } from "next";
import { siteOrigin } from "@/lib/project-links";
import { toolRegistry } from "@/lib/tools/catalog-entries";
import { getAvailableTools } from "@/lib/tools/registry";

export default function sitemap(): MetadataRoute.Sitemap {
  const toolPaths = getAvailableTools(toolRegistry).map(
    ({ slug }) => `/tools/${slug}`,
  );
  return ["/", "/about", "/privacy", "/feedback", ...toolPaths].map((path) => ({
    url: new URL(path, siteOrigin).href,
  }));
}
