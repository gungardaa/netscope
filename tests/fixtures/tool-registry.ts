import type { ToolDefinition } from "@/lib/tools/registry";

export const fixtureTool = {
  id: "I01",
  slug: "subnet-calculator",
  title: "Subnet Calculator",
  description: "Calculate the address range of a network.",
  category: "ip",
  aliases: ["CIDR"],
  modes: [
    {
      id: "local",
      label: "Browser",
      method: "local",
      availability: "available",
    },
    {
      id: "online",
      label: "Online",
      method: "server",
      availability: "unavailable",
    },
  ],
  loadWorkspace: async () => ({ default: () => null }),
} satisfies ToolDefinition;
