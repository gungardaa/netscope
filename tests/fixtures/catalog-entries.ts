import type { ToolDefinition } from "@/lib/tools/registry";
export const toolRegistry: readonly ToolDefinition[] = [
  {
    id: "fixture-local",
    slug: "text-length",
    title: "Text Length",
    description: "Count characters in text.",
    aliases: ["characters"],
    category: "utilities",
    modes: [
      {
        id: "local",
        label: "Browser",
        method: "local",
        availability: "available",
      },
    ],
    loadWorkspace: () => import("./fixture-workspace"),
  },
  {
    id: "fixture-dns",
    slug: "dns-reader",
    title: "DNS Reader",
    description: "Read a DNS record.",
    aliases: ["resolver"],
    category: "dns",
    modes: [
      {
        id: "local",
        label: "Browser",
        method: "local",
        availability: "available",
      },
    ],
    loadWorkspace: () => import("./fixture-workspace"),
  },
];
