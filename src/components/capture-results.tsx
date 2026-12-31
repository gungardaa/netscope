"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import type { CaptureOutput } from "@/lib/local/analysis/capture";
import type { CaptureFilters } from "@/lib/local/analysis/jobs";
import { runCapture } from "@/lib/local/analysis/run-worker";
import { fieldText } from "./local-workspace";
import { ResultFacts, ResultTables } from "./result-data";
import { ResultPanel, ToolForm } from "./tool-controls";

function seconds(form: FormData, field: string) {
  const raw = fieldText(form, field);
  if (!raw) return undefined;
  const value = Number(raw);
  if (!Number.isFinite(value) || value < 0) {
    throw new Error("Enter a non-negative number of seconds.");
  }
  return value;
}

export function CaptureResults({
  initial,
  file,
}: {
  initial: CaptureOutput;
  file?: File;
}) {
  const [output, setOutput] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const active = useRef<AbortController | null>(null);
  const { timeRange, protocols, conversations } = initial.capture;
  const duration = timeRange?.durationSeconds.toLocaleString("en-US", {
    maximumFractionDigits: 6,
  });

  useEffect(
    () => () => {
      const controller = active.current;
      active.current = null;
      controller?.abort();
    },
    [],
  );

  function clear() {
    setOutput(initial);
    setError("");
    setNotice("");
  }

  function cancel() {
    const controller = active.current;
    active.current = null;
    controller?.abort();
    setBusy(false);
    setNotice("Filtering canceled.");
  }

  async function apply(event: FormEvent<HTMLFormElement>) {
    if (active.current) return;
    const form = new FormData(event.currentTarget);
    setError("");
    setNotice("");
    const controller = new AbortController();
    try {
      const protocol = fieldText(form, "protocol");
      const conversation = fieldText(form, "conversation");
      const from = seconds(form, "from");
      const to = seconds(form, "to");
      if (from !== undefined && to !== undefined && from > to) {
        throw new Error("The start time must be at or before the end time.");
      }
      const filters: CaptureFilters = { protocol, conversation };
      if (from !== undefined || to !== undefined) {
        if (!timeRange) {
          throw new Error("This capture has no usable timestamps.");
        }
        filters.time = { captureStart: timeRange.first, from, to };
      }
      if (!protocol && !conversation && !filters.time) {
        clear();
        return;
      }
      active.current = controller;
      setBusy(true);
      const next = await runCapture(file, controller.signal, filters);
      if (active.current === controller) setOutput(next);
    } catch (reason) {
      if (!controller.signal.aborted) {
        setError(
          reason instanceof Error
            ? reason.message
            : "The capture could not be filtered.",
        );
      }
    } finally {
      if (active.current === controller) {
        active.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <ResultPanel
      result={{
        method: "local",
        status: "success",
        freshness: output.freshness,
        data: output,
        warnings: output.warnings,
        sources: output.source ? [output.source] : undefined,
      }}
    >
      {initial.capture.packets > 0 && (
        <section
          className="capture-filters"
          aria-labelledby="capture-filter-heading"
        >
          <h3 id="capture-filter-heading">Filter packets</h3>
          <ToolForm
            onSubmit={apply}
            onReset={clear}
            onCancel={cancel}
            busy={busy}
            submitLabel="Apply filters"
            resetLabel="Clear filters"
            method={
              duration === undefined
                ? "This capture has no usable timestamps."
                : `The capture spans ${duration} s from its earliest timestamp. A time filter omits packets without timestamps.`
            }
          >
            <fieldset className="capture-filter-fields" disabled={busy}>
              <div className="field capture-filter-choice">
                <label htmlFor="capture-protocol">Protocol</label>
                <select id="capture-protocol" name="protocol">
                  <option value="">All protocols</option>
                  {protocols.map((protocol) => (
                    <option key={protocol}>{protocol}</option>
                  ))}
                </select>
              </div>
              <div className="field capture-filter-choice">
                <label htmlFor="capture-conversation">Conversation</label>
                <select id="capture-conversation" name="conversation">
                  <option value="">All conversations</option>
                  {conversations.map((conversation) => (
                    <option key={conversation}>{conversation}</option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="capture-from">From (seconds)</label>
                <input
                  id="capture-from"
                  name="from"
                  type="number"
                  min="0"
                  step="any"
                  placeholder="Start"
                  disabled={!timeRange}
                />
              </div>
              <div className="field">
                <label htmlFor="capture-to">To (seconds)</label>
                <input
                  id="capture-to"
                  name="to"
                  type="number"
                  min="0"
                  step="any"
                  placeholder="End"
                  disabled={!timeRange}
                />
              </div>
            </fieldset>
            {error && (
              <p className="local-error" role="alert">
                {error}
              </p>
            )}
          </ToolForm>
          <p role="status">
            {notice && `${notice} `}
            Showing {output.capture.packets.toLocaleString("en-US")} of{" "}
            {initial.capture.packets.toLocaleString("en-US")} packets.
          </p>
        </section>
      )}
      {output.facts && <ResultFacts items={output.facts} />}
      {output.capture.packets === 0 ? (
        <p>
          {initial.capture.packets
            ? "No packets match these filters."
            : "This capture has no packet records."}
        </p>
      ) : (
        output.tables && <ResultTables tables={output.tables} />
      )}
    </ResultPanel>
  );
}
