import type { ComponentType } from "react";
import type { ToolMethod } from "./results";

export const toolCategories = {
  network: "Network diagnostics",
  dns: "DNS, domain, and routing",
  security: "Defensive security",
  analysis: "Packet, file, and log analysis",
  ip: "IP and subnet",
  utilities: "Cryptography and developer utilities",
} as const;

type ToolMode = {
  id: string;
  label: string;
  method: ToolMethod;
  availability: "available" | "unavailable";
  limits?: readonly string[];
};

export type ToolDefinition = {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: keyof typeof toolCategories;
  aliases: readonly string[];
  modes: readonly ToolMode[];
  loadWorkspace?: () => Promise<{ default: ComponentType<{ slug: string }> }>;
};

export function getAvailableTools(registry: readonly ToolDefinition[]) {
  return registry.flatMap((tool) => {
    const modes = tool.modes.filter(
      (mode) => mode.availability === "available",
    );
    if (!tool.loadWorkspace || modes.length === 0) {
      return [];
    }

    return [{ ...tool, modes, loadWorkspace: tool.loadWorkspace }];
  });
}
