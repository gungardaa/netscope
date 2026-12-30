import { describe, expect, it } from "vitest";
import { getAvailableTools, type ToolDefinition } from "@/lib/tools/registry";
import { fixtureTool } from "../fixtures/tool-registry";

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
});
