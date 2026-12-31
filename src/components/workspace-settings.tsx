"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { TriangleAlert } from "lucide-react";
import { describeResult } from "@/lib/local/defensive-report";
import { resetThemePreference } from "./theme";
import { updateWorkspace, useWorkspace } from "./workspace-store";

const clearActions = [
  {
    key: "favorites",
    title: "Clear favorites",
    description:
      "This removes all starred tools from Favorites in this browser.",
    success: "Favorites cleared.",
  },
  {
    key: "history",
    title: "Clear saved history",
    description:
      "This permanently deletes every saved check summary from this browser.",
    success: "Saved history cleared.",
  },
] as const;

type Removal = {
  title: string;
  description: string;
  label: string;
  success: string;
  apply: () => boolean;
  section: "history" | "data";
};

export function WorkspaceSettings() {
  const { ready, available, data } = useWorkspace();
  const [notice, setNotice] = useState("");
  const [removal, setRemoval] = useState<Removal | null>(null);
  const dialog = useRef<HTMLDialogElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const historyHeading = useRef<HTMLHeadingElement>(null);
  const dataHeading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    if (removal && dialog.current && !dialog.current.open) {
      dialog.current.showModal();
      cancel.current?.focus();
    }
  }, [removal]);

  function announce(ok: boolean, message: string) {
    setNotice(
      ok ? message : "Could not update NetScope’s data in this browser.",
    );
  }

  function confirmRemoval() {
    if (!removal) return;
    dialog.current?.close();
    const ok = removal.apply();
    announce(ok, removal.success);
    if (ok) {
      const heading =
        removal.section === "history" ? historyHeading : dataHeading;
      heading.current?.focus({ preventScroll: true });
    }
  }

  if (!ready) return <p role="status">Loading browser preferences…</p>;
  if (!available) {
    return (
      <p role="status">
        This browser is blocking local storage. Tools can still run.
      </p>
    );
  }

  return (
    <>
      <section className="workspace-section" aria-labelledby="history-heading">
        <div className="workspace-section-head">
          <h2 id="history-heading" ref={historyHeading} tabIndex={-1}>
            Saved history
          </h2>
          <Link className="action" href="/tools/defensive-report-builder">
            Build a report
          </Link>
        </div>
        <label className="local-check">
          <input
            type="checkbox"
            checked={data.historyEnabled}
            onChange={(event) => {
              const historyEnabled = event.currentTarget.checked;
              announce(
                updateWorkspace((current) => ({ ...current, historyEnabled })),
                historyEnabled
                  ? "Local history enabled."
                  : "Local history turned off.",
              );
            }}
          />
          Allow saving summaries to local history
        </label>
        <p className="field-hint">
          Eligible tools save a summary when you choose Save to history. Turning
          this off keeps summaries you already saved.
        </p>
        {data.history.length ? (
          <ul className="saved-checks">
            {data.history.map((item) => {
              const check = describeResult(item);
              return (
                <li key={item.id} className="saved-check">
                  <details>
                    <summary>
                      <strong>{check.title}</strong>
                      <time dateTime={check.checkedAt}>{check.checkedAt}</time>
                    </summary>
                    <ul>
                      {check.observations.map(({ label, value }) => (
                        <li key={label}>
                          {label} ({value})
                        </li>
                      ))}
                    </ul>
                  </details>
                  <button
                    className="action"
                    aria-haspopup="dialog"
                    aria-label={
                      "Remove " +
                      check.title +
                      " summary from " +
                      check.checkedAt
                    }
                    onClick={() =>
                      setRemoval({
                        title: "Remove saved summary",
                        description: `This permanently deletes the saved ${check.title} summary from this browser.`,
                        label: "Remove summary",
                        success: "Summary removed.",
                        section: "history",
                        apply: () =>
                          updateWorkspace((current) => ({
                            ...current,
                            history: current.history.filter(
                              ({ id }) => id !== item.id,
                            ),
                          })),
                      })
                    }
                  >
                    Remove
                  </button>
                </li>
              );
            })}
          </ul>
        ) : (
          <div className="workspace-empty">
            <p>No summaries saved.</p>
            <p className="field-hint">
              Save a result from Security Headers, Cookie Flag Inspector,
              Certificate Expiry, or Connection Diagnostics.
            </p>
          </div>
        )}
      </section>
      <section className="workspace-section" aria-labelledby="data-heading">
        <h2 id="data-heading" ref={dataHeading} tabIndex={-1}>
          Browser data
        </h2>
        <div className="data-controls">
          <button
            className="action"
            onClick={() =>
              announce(resetThemePreference(), "Theme reset to System.")
            }
          >
            Reset theme
          </button>
          {clearActions.map(({ key, title, description, success }) => (
            <button
              key={key}
              className="action"
              aria-haspopup="dialog"
              disabled={!data[key].length}
              onClick={() =>
                setRemoval({
                  title,
                  description,
                  label: title,
                  success,
                  section: "data",
                  apply: () =>
                    updateWorkspace((current) => ({ ...current, [key]: [] })),
                })
              }
            >
              {title}
            </button>
          ))}
          <button
            className="action danger-outline"
            aria-haspopup="dialog"
            onClick={() =>
              setRemoval({
                title: "Clear all NetScope data",
                description:
                  "This removes your saved summaries, favorites, and NetScope preferences from this browser. This action can’t be undone.",
                label: "Clear all data",
                success: "NetScope data cleared.",
                section: "data",
                apply: () => {
                  const workspaceCleared = updateWorkspace(() => null);
                  const themeCleared = resetThemePreference();
                  return workspaceCleared && themeCleared;
                },
              })
            }
          >
            Clear all NetScope data
          </button>
        </div>
        <p role="status">{notice}</p>
      </section>
      <dialog
        ref={dialog}
        role="alertdialog"
        aria-labelledby="removal-title"
        aria-describedby="removal-description"
        className="removal-dialog"
        onClose={(event) => {
          if (!event.currentTarget.open) setRemoval(null);
        }}
      >
        <div className="removal-warning">
          <span className="removal-icon">
            <TriangleAlert size={20} aria-hidden="true" />
          </span>
          <div>
            <h2 id="removal-title">{removal?.title}</h2>
            <p id="removal-description">{removal?.description}</p>
          </div>
        </div>
        <div className="removal-actions">
          <button
            className="action"
            ref={cancel}
            onClick={() => dialog.current?.close()}
          >
            Cancel
          </button>
          <button className="action danger" onClick={confirmRemoval}>
            {removal?.label}
          </button>
        </div>
      </dialog>
    </>
  );
}
