import Link from "next/link";
import { toolCategories } from "@/lib/tools/registry";
import { notFound } from "next/navigation";
import { getAvailableTools } from "@/lib/tools/registry";
import { toolRegistry } from "@/lib/tools/catalog-entries";
import { toolSlugSchema } from "@/lib/validation/tool-slug";
import { FavoriteTool } from "@/components/favorite-tool";

export default async function ToolPage({
  params,
}: {
  params: Promise<{ slug: string }>;
}) {
  const slug = toolSlugSchema.safeParse((await params).slug);
  if (!slug.success) {
    notFound();
  }

  const tool = getAvailableTools(toolRegistry).find(
    (entry) => entry.slug === slug.data,
  );
  if (!tool) {
    notFound();
  }

  const { default: Workspace } = await tool.loadWorkspace();
  return (
    <article>
      <nav aria-label="Breadcrumb" className="crumb">
        <Link href={"/?category=" + tool.category}>
          {toolCategories[tool.category]}
        </Link>{" "}
        / {tool.title}
      </nav>
      <div className="page-head">
        <div className="tool-title">
          <h1>{tool.title}</h1>
          <FavoriteTool key={tool.id} id={tool.id} />
        </div>
        <p>{tool.description}</p>
      </div>
      <Workspace slug={tool.slug} />
    </article>
  );
}
