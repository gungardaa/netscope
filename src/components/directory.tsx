"use client";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import { ArrowRight, Layers3, Search } from "lucide-react";
import {
  categoryFrom,
  searchCatalog,
  type CatalogItem,
  type Category,
} from "@/lib/tools/catalog";
import { toolCategories } from "@/lib/tools/registry";
import { categoryIcons } from "./catalog-icons";

export function Directory({
  items,
  category = null,
}: {
  items: CatalogItem[];
  category?: Category | null;
}) {
  const [query, setQuery] = useState("");
  const results = searchCatalog(items, query, category);
  const groups = Array.from(new Set(results.map((item) => item.category)));
  return (
    <>
      <div className="page-head">
        <h1>{category ? toolCategories[category] : "Tools"}</h1>
        <p>Network diagnostics, defensive security, and developer utilities.</p>
      </div>
      {items.length > 0 && (
        <label className="search-field">
          <Search size={18} />
          <input
            type="search"
            aria-label="Search tools"
            placeholder="Search tools"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </label>
      )}
      <div className="section-line">
        <h2>{category ? "Category tools" : "Tool directory"}</h2>
        <span aria-live="polite">
          {results.length} {results.length === 1 ? "tool" : "tools"}
        </span>
      </div>
      {results.length === 0 ? (
        <section className="empty-panel">
          <span className="empty-icon" aria-hidden="true">
            <Layers3 size={26} />
          </span>
          <h3>
            {query.trim()
              ? "No tools match your search."
              : category
                ? "No tools are available in this category."
                : "No tools are available yet."}
          </h3>
          {query.trim() ? (
            <button className="action" onClick={() => setQuery("")}>
              Clear search
            </button>
          ) : category ? (
            <Link className="text-link" href="/">
              All tools <ArrowRight size={15} />
            </Link>
          ) : (
            <Link className="text-link" href="/about">
              About NetScope <ArrowRight size={15} />
            </Link>
          )}
        </section>
      ) : (
        groups.map((group) => (
          <section key={group} className="tool-group">
            {!category && <h3>{toolCategories[group]}</h3>}
            {results
              .filter((item) => item.category === group)
              .map((item) => {
                const Icon = categoryIcons[group];
                return (
                  <Link
                    key={item.slug}
                    className="tool-row"
                    href={"/tools/" + item.slug}
                  >
                    <Icon size={20} />
                    <span>
                      <strong>{item.title}</strong>
                      <small>{item.description}</small>
                    </span>
                    <ArrowRight size={16} />
                  </Link>
                );
              })}
          </section>
        ))
      )}
    </>
  );
}
export function FilteredDirectory({ items }: { items: CatalogItem[] }) {
  const category = categoryFrom(useSearchParams().get("category"));
  return <Directory key={category} items={items} category={category} />;
}
