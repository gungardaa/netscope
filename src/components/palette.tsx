"use client";
import { useState, useRef, useEffect } from "react";
import { useRouter } from "next/navigation";
import { Search, X } from "lucide-react";
import { searchCatalog, type CatalogItem } from "@/lib/tools/catalog";
import { toolCategories } from "@/lib/tools/registry";

export function Palette({
  items,
  onClose,
}: {
  items: CatalogItem[];
  onClose: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const router = useRouter();
  const [query, setQuery] = useState("");
  const [index, setIndex] = useState(0);
  const results = searchCatalog(items, query);
  useEffect(() => {
    const el = dialog.current!;
    el.showModal();
    return () => el.close();
  }, []);
  useEffect(() => {
    document
      .getElementById("palette-result-" + index)
      ?.scrollIntoView({ block: "nearest" });
  }, [index, query]);
  function open(item: CatalogItem) {
    dialog.current?.close();
    router.push("/tools/" + item.slug);
  }
  return (
    <dialog
      className="palette"
      ref={dialog}
      aria-label="Search tools"
      onClose={(event) => {
        if (!event.currentTarget.open) onClose();
      }}
      onClick={(e) => {
        if (e.target === dialog.current) dialog.current.close();
      }}
    >
      <div className="palette-inner">
        <div className="palette-input">
          <Search size={18} />
          <input
            autoFocus
            role="combobox"
            aria-label="Find a tool"
            aria-autocomplete="list"
            aria-expanded="true"
            aria-controls="palette-results"
            aria-activedescendant={
              results.length ? "palette-result-" + index : undefined
            }
            placeholder="Find a tool…"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setIndex(0);
            }}
            onKeyDown={(e) => {
              if (!results.length) return;
              if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                e.preventDefault();
                setIndex(
                  (index + results.length + (e.key === "ArrowDown" ? 1 : -1)) %
                    results.length,
                );
              }
              if (e.key === "Enter") {
                e.preventDefault();
                open(results[index]);
              }
            }}
          />
          <button
            className="icon-btn"
            aria-label="Close search"
            onClick={() => dialog.current?.close()}
          >
            <X size={18} />
          </button>
        </div>
        <ul role="listbox" aria-label="Tools" id="palette-results">
          {results.map((item, i) => (
            <li
              id={"palette-result-" + i}
              key={item.slug}
              role="option"
              aria-selected={index === i}
              onClick={() => open(item)}
            >
              {item.title}
              <small>{toolCategories[item.category]}</small>
            </li>
          ))}
        </ul>
        {!results.length && <p role="status">No tools match your search.</p>}
      </div>
    </dialog>
  );
}
