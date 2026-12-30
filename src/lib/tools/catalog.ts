import {
  toolCategories,
  getAvailableTools,
  type ToolDefinition,
} from "./registry";
export type CatalogItem = Pick<
  ToolDefinition,
  "id" | "slug" | "title" | "description" | "category" | "aliases"
>;
export type Category = CatalogItem["category"];
export function catalogItems(
  registry: readonly ToolDefinition[],
): CatalogItem[] {
  return getAvailableTools(registry).map(
    ({ id, slug, title, description, category, aliases }) => ({
      id,
      slug,
      title,
      description,
      category,
      aliases,
    }),
  );
}
export function categoryFrom(value: string | null): Category | null {
  return value && Object.hasOwn(toolCategories, value)
    ? (value as Category)
    : null;
}
export function searchCatalog(
  items: readonly CatalogItem[],
  query: string,
  category: Category | null = null,
) {
  const term = query.trim().toLowerCase();
  return items
    .filter((item) => !category || item.category === category)
    .map((item) => {
      const name = item.title.toLowerCase();
      const rank = name === term ? 0 : name.startsWith(term) ? 1 : 2;
      const fields = [
        name,
        item.category,
        toolCategories[item.category],
        ...item.aliases,
      ];
      return {
        item,
        rank,
        matches: fields.some((field) => field.toLowerCase().includes(term)),
      };
    })
    .filter((match) => match.matches)
    .sort(
      (a, b) =>
        a.rank - b.rank || a.item.title.localeCompare(b.item.title, "en"),
    )
    .map((match) => match.item);
}
