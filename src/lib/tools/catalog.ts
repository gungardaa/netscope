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
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const phrase = words.join(" ");
  return items
    .filter((item) => !category || item.category === category)
    .map((item) => {
      const name = item.title.toLowerCase();
      const fields = [
        name,
        item.category,
        toolCategories[item.category],
        ...item.aliases,
      ].map((field) => field.toLowerCase());
      const rank =
        name === phrase
          ? 0
          : name.startsWith(phrase)
            ? 1
            : words.every((word) => name.includes(word))
              ? 2
              : 3;
      return {
        item,
        rank,
        matches: words.every((word) =>
          fields.some((field) => field.includes(word)),
        ),
      };
    })
    .filter((match) => match.matches)
    .sort(
      (a, b) =>
        a.rank - b.rank || a.item.title.localeCompare(b.item.title, "en"),
    )
    .map((match) => match.item);
}
