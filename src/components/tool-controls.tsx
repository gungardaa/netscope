"use client";
import { useId, useState, type FormEventHandler, type ReactNode } from "react";
import type { ToolResult } from "@/lib/tools/results";
import type { HistoryMeasurement } from "@/lib/local/workspace-data";
import { downloadText } from "@/lib/local/download";
import { SaveToHistory } from "./save-to-history";
export function ToolForm({
  children,
  onSubmit,
  method,
  busy = false,
  progress,
  onCancel,
  onReset,
  submitLabel = "Run",
  resetLabel = "Reset",
}: {
  children: ReactNode;
  onSubmit: FormEventHandler<HTMLFormElement>;
  method: string;
  busy?: boolean;
  progress?: number;
  onCancel?: () => void;
  onReset?: () => void;
  submitLabel?: string;
  resetLabel?: string;
}) {
  return (
    <form
      className="tool-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (!busy) onSubmit(e);
      }}
      onReset={onReset}
    >
      {children}
      <p className="method">{method}</p>
      <div className="tool-form-actions">
        <button className="action primary" type="submit" disabled={busy}>
          {submitLabel}
        </button>
        {busy && (
          <div className="tool-form-pending">
            <span role="status">Running…</span>
            {onCancel && (
              <button type="button" className="action" onClick={onCancel}>
                Cancel
              </button>
            )}
          </div>
        )}
        {!busy && onReset && (
          <button type="reset" className="action">
            {resetLabel}
          </button>
        )}
      </div>
      {busy && progress !== undefined && (
        <progress
          className="tool-form-progress"
          max={100}
          value={progress}
          aria-label="Progress"
        />
      )}
    </form>
  );
}
export function TextField({
  label,
  value,
  onChange,
  error,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  error?: string;
}) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-invalid={!!error}
        aria-describedby={error ? id + "-error" : undefined}
      />
      {error && (
        <p role="alert" id={id + "-error"}>
          {error}
        </p>
      )}
    </div>
  );
}
const methods = {
  local: "Local calculation",
  "browser-request": "Browser request",
  server: "Server observation",
  provider: "Provider lookup",
};
export function ResultPanel({
  result,
  children,
  exportData,
  copyText,
  history,
}: {
  result: ToolResult<unknown>;
  children?: ReactNode;
  exportData?: Readonly<Record<string, unknown>>;
  copyText?: string;
  history?: HistoryMeasurement;
}) {
  const [notice, setNotice] = useState("");
  const ok = "data" in result;
  const heading = ok
    ? result.status === "partial"
      ? "Partial result"
      : "Result"
    : "Result unavailable";
  const canDownload = ok && exportData !== undefined;
  const serialize = () =>
    JSON.stringify({ ...result, data: exportData }, null, 2);
  async function copy() {
    try {
      await navigator.clipboard.writeText(copyText ?? serialize());
      setNotice("Copied.");
    } catch {
      setNotice("Copy failed. Select the result to copy it manually.");
    }
  }
  return (
    <section className="result" aria-label="Result">
      <h2>{heading}</h2>
      <div role="status" className={ok ? "sr-only" : undefined}>
        {ok
          ? result.status === "partial"
            ? "Partial result available."
            : "Result available."
          : result.error.message}
        {!ok && result.error.retryAfterSeconds !== undefined && (
          <p>Try again in {result.error.retryAfterSeconds} seconds.</p>
        )}
      </div>
      {ok && children}
      <p className="method">
        {[
          result.freshness
            ? `${methods[result.method]} (${result.freshness})`
            : methods[result.method],
          result.observedAt,
          ...(result.sources ?? []).map((source) => {
            const detail = [source.status, source.observedAt]
              .filter(Boolean)
              .join(", ");
            return detail ? `${source.name} (${detail})` : source.name;
          }),
        ]
          .filter(Boolean)
          .join(", ")}
      </p>
      {result.warnings?.map((warning, i) => (
        <p key={i}>{warning}</p>
      ))}
      {ok && (copyText !== undefined || canDownload) && (
        <div className="result-actions">
          <button className="action" onClick={copy}>
            Copy result
          </button>
          {canDownload && (
            <button
              className="action"
              onClick={() =>
                downloadText(
                  serialize(),
                  "application/json",
                  "netscope-result.json",
                )
              }
            >
              Download JSON
            </button>
          )}
          <span role="status">{notice}</span>
        </div>
      )}
      {ok && history && (
        <SaveToHistory key={history.checkedAt} measurement={history} />
      )}
    </section>
  );
}
