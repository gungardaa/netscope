"use client";

import Link from "next/link";
import { useState } from "react";
import {
  historyLimit,
  makeSavedResult,
  type HistoryMeasurement,
} from "@/lib/local/workspace-data";
import { updateWorkspace, useWorkspace } from "./workspace-store";

export function SaveToHistory({
  measurement,
}: {
  measurement: HistoryMeasurement;
}) {
  const { data, available, ready } = useWorkspace();
  const [savedId, setSavedId] = useState<string>();
  const [notice, setNotice] = useState("");
  const saved = data.history.some((item) => item.id === savedId);
  const enable = !data.historyEnabled;

  function save() {
    const id = crypto.randomUUID?.();
    const entry = id ? makeSavedResult(measurement, id) : undefined;
    if (!entry) {
      setNotice("This result could not be saved.");
      return;
    }
    let reason = "";
    const updated = updateWorkspace((current) => {
      if (current.history.length >= historyLimit) {
        reason = "History is full. Remove a summary in Workspace.";
        return current;
      }
      if (!enable && !current.historyEnabled) {
        reason =
          "History was turned off. Enable it again to save this summary.";
        return current;
      }
      return {
        ...current,
        historyEnabled: true,
        history: [entry, ...current.history],
      };
    });
    if (!updated || reason) {
      setNotice(reason || "Could not save this summary in your browser.");
      return;
    }
    setSavedId(entry.id);
    setNotice("");
  }

  if (!ready) return null;
  return (
    <div className="history-save">
      {available ? (
        saved ? (
          <p role="status">
            Saved to history.{" "}
            <Link className="text-link" href="/workspace" prefetch={false}>
              Open Workspace
            </Link>
          </p>
        ) : (
          <>
            <button className="action" type="button" onClick={save}>
              {enable ? "Enable history and save summary" : "Save to history"}
            </button>
            <p className="field-hint">
              Saves a limited summary in this browser.
            </p>
          </>
        )
      ) : (
        <p className="field-hint">This browser is blocking local history.</p>
      )}
      {notice && <p role="status">{notice}</p>}
    </div>
  );
}
