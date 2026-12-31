import Link from "next/link";
import type { Metadata } from "next";
import { ArrowRight } from "lucide-react";
import { notFound } from "next/navigation";
import { getAvailableTools, toolCategories } from "@/lib/tools/registry";
import { toolRegistry } from "@/lib/tools/catalog-entries";
import { relatedToolsFor } from "@/lib/tools/related";
import { toolSlugSchema } from "@/lib/validation/tool-slug";
import { FavoriteTool } from "@/components/favorite-tool";

type ToolPageProps = {
  params: Promise<{ slug: string }>;
};

async function findTool(params: ToolPageProps["params"]) {
  const slug = toolSlugSchema.safeParse((await params).slug);
  if (!slug.success) {
    notFound();
  }

  const availableTools = getAvailableTools(toolRegistry);
  const tool = availableTools.find((entry) => entry.slug === slug.data);
  if (!tool) {
    notFound();
  }
  return { tool, availableTools };
}

export async function generateMetadata({
  params,
}: ToolPageProps): Promise<Metadata> {
  const { tool } = await findTool(params);
  const path = `/tools/${tool.slug}`;
  const preview = {
    title: `${tool.title} | NetScope`,
    description: tool.description,
  };
  return {
    title: tool.title,
    description: tool.description,
    alternates: { canonical: path },
    openGraph: { ...preview, url: path, siteName: "NetScope", type: "website" },
    twitter: { ...preview, card: "summary" },
  };
}

export default async function ToolPage({ params }: ToolPageProps) {
  const { tool, availableTools } = await findTool(params);
  const { default: Workspace } = await tool.loadWorkspace();
  const related = relatedToolsFor(tool.slug, availableTools);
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
      {related.length > 0 && (
        <section
          className="related-tools"
          aria-labelledby="related-tools-heading"
        >
          <h2 id="related-tools-heading">Related tools</h2>
          {related.map((item) => (
            <Link
              key={item.slug}
              className="tool-row"
              href={`/tools/${item.slug}`}
              prefetch={false}
            >
              <span>
                <strong>{item.title}</strong>
                <small>{item.description}</small>
              </span>
              <ArrowRight size={16} aria-hidden="true" />
            </Link>
          ))}
        </section>
      )}
    </article>
  );
}
