"use client";

import { useMemo, useSyncExternalStore } from "react";
import {
  decodeWorkspace,
  workspaceKey,
  type WorkspaceData,
} from "@/lib/local/workspace-data";
import type { CatalogItem } from "@/lib/tools/catalog";

const changeEvent = "netscope-workspace-change";

function subscribe(onChange: () => void) {
  window.addEventListener(changeEvent, onChange);
  const onStorage = (event: StorageEvent) => {
    if (event.key === null || event.key === workspaceKey) onChange();
  };
  window.addEventListener("storage", onStorage);
  return () => {
    window.removeEventListener(changeEvent, onChange);
    window.removeEventListener("storage", onStorage);
  };
}

function read() {
  try {
    return localStorage.getItem(workspaceKey);
  } catch {
    return false;
  }
}

export function useWorkspace() {
  const raw = useSyncExternalStore(subscribe, read, () => undefined);
  return {
    data: useMemo(
      () => decodeWorkspace(typeof raw === "string" ? raw : null),
      [raw],
    ),
    ready: raw !== undefined,
    available: raw !== undefined && raw !== false,
  };
}

export function updateWorkspace(
  update: (data: WorkspaceData) => WorkspaceData | null,
) {
  try {
    const current = decodeWorkspace(localStorage.getItem(workspaceKey));
    const next = update(current);
    if (next === null) {
      localStorage.removeItem(workspaceKey);
    } else if (next !== current) {
      localStorage.setItem(workspaceKey, JSON.stringify(next));
    }
    window.dispatchEvent(new Event(changeEvent));
    return true;
  } catch {
    return false;
  }
}

export function availableItems(ids: readonly string[], items: CatalogItem[]) {
  return ids.flatMap((id) => {
    const item = items.find((candidate) => candidate.id === id);
    return item ? [item] : [];
  });
}
