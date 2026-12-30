"use client";

import { useState } from "react";
import { Star } from "lucide-react";
import { updateWorkspace, useWorkspace } from "./workspace-store";

export function FavoriteTool({ id }: { id: string }) {
  const { data, available } = useWorkspace();
  const [error, setError] = useState(false);
  const favorite = data.favorites.includes(id);
  return (
    <div className="favorite-control">
      <button
        type="button"
        className="action"
        aria-pressed={favorite}
        disabled={!available}
        onClick={() => {
          const saved = updateWorkspace((current) => ({
            ...current,
            favorites: current.favorites.includes(id)
              ? current.favorites.filter((item) => item !== id)
              : [...current.favorites, id],
          }));
          setError(!saved);
        }}
      >
        <Star size={16} aria-hidden="true" />
        Favorite
      </button>
      {error && (
        <p role="status">Could not update favorites in this browser.</p>
      )}
    </div>
  );
}
