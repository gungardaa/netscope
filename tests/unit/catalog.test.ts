import { describe, it, expect } from "vitest";
import { searchCatalog, categoryFrom, catalogItems } from "@/lib/tools/catalog";
import { fixtureTool } from "../fixtures/tool-registry";
const [base] = catalogItems([fixtureTool]);
const items = [
  { ...base, title: "DNS Overview", category: "dns" as const },
  { ...base, title: "DNS", category: "dns" as const },
  base,
];
describe("catalog discovery", () => {
  it("ranks exact names, prefixes and aliases", () => {
    expect(
      searchCatalog(
        items.map((item) => ({ ...item, aliases: ["dns"] })),
        " DnS ",
      ).map((x) => x.title),
    ).toEqual(["DNS", "DNS Overview", "Subnet Calculator"]);
  });
  it("scopes alias and category matches", () => {
    expect(searchCatalog(items, "cidr", "ip")).toEqual([base]);
    expect(searchCatalog(items, "subnet", "dns")).toEqual([]);
    expect(searchCatalog(items, "domain")).toHaveLength(2);
  });
  it("matches all words across the title, category, and aliases", () => {
    expect(searchCatalog(items, " CIDR  calculator subnet ")).toEqual([base]);
    expect(searchCatalog(items, "calculator cidr", "dns")).toEqual([]);
    expect(searchCatalog(items, "cidr missing")).toEqual([]);
  });
  it("prefers a title containing all words over a match that needs aliases", () => {
    const aliasMatch = { ...base, aliases: ["dns", "overview"] };
    expect(
      searchCatalog([...items.slice(0, 2), aliasMatch], "overview dns"),
    ).toEqual([items[0], aliasMatch]);
  });
  it("falls back for unknown categories", () => {
    expect(categoryFrom("constructor")).toBeNull();
    expect(categoryFrom("ip")).toBe("ip");
  });
});
