"use client";
import { useId, useState, type FormEventHandler, type ReactNode } from "react";
import type { ToolResult } from "@/lib/tools/results";
export function ToolForm({
  children,
  onSubmit,
  method,
  busy = false,
  progress,
  onCancel,
  submitLabel = "Run",
}: {
  children: ReactNode;
  onSubmit: FormEventHandler<HTMLFormElement>;
  method: string;
  busy?: boolean;
  progress?: number;
  onCancel?: () => void;
  submitLabel?: string;
}) {
  return (
    <form
      className="tool-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (!busy) onSubmit(e);
      }}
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
}: {
  result: ToolResult<unknown>;
  children?: ReactNode;
  exportData?: Readonly<Record<string, unknown>>;
  copyText?: string;
}) {
  const [notice, setNotice] = useState("");
  const ok = "data" in result;
  const exportText =
    ok && exportData !== undefined
      ? JSON.stringify({ ...result, data: exportData }, null, 2)
      : undefined;
  async function copy() {
    try {
      await navigator.clipboard.writeText(copyText ?? exportText ?? "");
      setNotice("Copied.");
    } catch {
      setNotice("Copy failed. Select the result to copy it manually.");
    }
  }
  function download() {
    const url = URL.createObjectURL(
      new Blob([exportText!], { type: "application/json" }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = "netscope-result.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <section className="result" aria-label="Result">
      <h2>
        {ok
          ? result.status === "partial"
            ? "Partial result"
            : "Result"
          : "Result unavailable"}
      </h2>
      <div role="status">
        {ok ? children : result.error.message}
        {!ok && result.error.retryAfterSeconds !== undefined && (
          <p>Try again in {result.error.retryAfterSeconds} seconds.</p>
        )}
      </div>
      <p className="method">
        {[
          methods[result.method],
          result.freshness,
          result.observedAt,
          ...(result.sources ?? []).map((source) =>
            [source.name, source.status, source.observedAt]
              .filter(Boolean)
              .join(" · "),
          ),
        ]
          .filter(Boolean)
          .join(" · ")}
      </p>
      {result.warnings?.map((warning, i) => (
        <p key={i}>{warning}</p>
      ))}
      {ok && (copyText !== undefined || exportText !== undefined) && (
        <div className="result-actions">
          <button className="action" onClick={copy}>
            Copy result
          </button>
          {exportText !== undefined && (
            <button className="action" onClick={download}>
              Download JSON
            </button>
          )}
          <span role="status">{notice}</span>
        </div>
      )}
    </section>
  );
}
