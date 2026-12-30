"use client";

import Link from "next/link";
import { ArrowRight, Star } from "lucide-react";
import type { CatalogItem } from "@/lib/tools/catalog";
import { categoryIcons } from "./catalog-icons";
import { availableItems, useWorkspace } from "./workspace-store";

export function FavoritesDirectory({ items }: { items: CatalogItem[] }) {
  const { ready, available, data } = useWorkspace();
  const favorites = availableItems(data.favorites, items);

  if (!ready) return <p role="status">Loading favorites…</p>;
  if (favorites.length > 0) {
    return (
      <ul className="favorites-list" role="list">
        {favorites.map((tool) => {
          const Icon = categoryIcons[tool.category];
          return (
            <li key={tool.id}>
              <Link
                className="tool-row"
                href={"/tools/" + tool.slug}
                prefetch={false}
              >
                <span className="favorite-item-icon" aria-hidden="true">
                  <Icon size={18} />
                </span>
                <span>
                  <strong>{tool.title}</strong>
                  <small>{tool.description}</small>
                </span>
                <ArrowRight size={16} aria-hidden="true" />
              </Link>
            </li>
          );
        })}
      </ul>
    );
  }
  return (
    <section
      className="empty-panel favorites-empty"
      aria-labelledby="favorites-empty-heading"
    >
      <span className="empty-icon" aria-hidden="true">
        <Star size={22} />
      </span>
      <h2 id="favorites-empty-heading">
        {available ? "No favorites yet" : "Favorites unavailable"}
      </h2>
      <p>
        {available
          ? "Open a tool and select its star to save it here."
          : "This browser is blocking local storage. You can still use every available tool."}
      </p>
      <Link className="action primary" href="/">
        Browse tools <ArrowRight size={16} aria-hidden="true" />
      </Link>
    </section>
  );
}
