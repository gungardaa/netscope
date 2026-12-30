import type { Metadata } from "next";
import { FavoritesDirectory } from "@/components/favorites-directory";
import { catalogItems } from "@/lib/tools/catalog";
import { toolRegistry } from "@/lib/tools/catalog-entries";

export const metadata: Metadata = { title: "Favorites" };

export default function FavoritesPage() {
  return (
    <div className="personal-workspace">
      <div className="page-head">
        <h1>Favorites</h1>
        <p>Quick access to the tools you’ve starred in this browser.</p>
      </div>
      <FavoritesDirectory items={catalogItems(toolRegistry)} />
    </div>
  );
}
