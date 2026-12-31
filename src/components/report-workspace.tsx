"use client";

import Link from "next/link";
import { useState } from "react";
import {
  buildDefensiveReport,
  describeResult,
  reportMarkdown,
  reportNotesLimit,
} from "@/lib/local/defensive-report";
import { downloadText } from "@/lib/local/download";
import { useWorkspace } from "./workspace-store";

export default function ReportWorkspace() {
  const { available, ready, data } = useWorkspace();
  const [selected, setSelected] = useState<string[]>([]);
  const [notes, setNotes] = useState("");
  const included = data.history.filter((item) => selected.includes(item.id));
  const report = buildDefensiveReport(included, notes);

  return (
    <div className="defensive-report">
      <section
        className="tool-form report-controls"
        aria-labelledby="report-selection"
      >
        <h2 id="report-selection">Choose saved summaries</h2>
        {!ready ? (
          <p role="status">Loading saved summaries…</p>
        ) : !available ? (
          <p role="status">This browser is blocking access to saved history.</p>
        ) : !data.history.length ? (
          <div className="workspace-empty">
            <p>No summaries available.</p>
            <p className="field-hint">
              Run an eligible tool and save its summary before building a
              report.
            </p>
            <Link className="text-link" href="/workspace">
              Open Workspace
            </Link>
          </div>
        ) : (
          <>
            {data.history.map((item) => {
              const check = describeResult(item);
              return (
                <label className="report-choice" key={item.id}>
                  <input
                    type="checkbox"
                    checked={selected.includes(item.id)}
                    onChange={(event) => {
                      const checked = event.currentTarget.checked;
                      setSelected((ids) =>
                        checked
                          ? [...ids, item.id]
                          : ids.filter((id) => id !== item.id),
                      );
                    }}
                  />
                  <span>
                    {check.title}
                    <time dateTime={check.checkedAt}>{check.checkedAt}</time>
                  </span>
                </label>
              );
            })}
            <div className="field report-notes">
              <label htmlFor="report-notes">Notes (optional)</label>
              <textarea
                id="report-notes"
                rows={3}
                value={notes}
                maxLength={reportNotesLimit}
                aria-describedby="report-notes-hint"
                onChange={(event) => setNotes(event.currentTarget.value)}
              />
              <p className="field-hint" id="report-notes-hint">
                Notes are included in exports and kept only while this page is
                open.
              </p>
            </div>
            <p role="status" className="method">
              {included.length}{" "}
              {included.length === 1 ? "summary" : "summaries"} selected
            </p>
          </>
        )}
      </section>
      {included.length > 0 && (
        <section
          className="result report-preview"
          aria-labelledby="report-title"
        >
          <div className="workspace-section-head">
            <h2 id="report-title">{report.title}</h2>
            <div className="data-controls report-controls">
              <button
                className="action"
                onClick={() =>
                  downloadText(
                    reportMarkdown(report),
                    "text/markdown;charset=utf-8",
                    "netscope-report.md",
                  )
                }
              >
                Download Markdown
              </button>
              <button
                className="action"
                onClick={() =>
                  downloadText(
                    JSON.stringify(report, null, 2),
                    "application/json",
                    "netscope-report.json",
                  )
                }
              >
                Download JSON
              </button>
              <button className="action" onClick={() => window.print()}>
                Print report
              </button>
            </div>
          </div>
          {report.checks.map((check, index) => (
            <section className="report-check" key={included[index].id}>
              <h3>{check.title}</h3>
              <dl className="report-metadata">
                <div>
                  <dt>Checked (UTC)</dt>
                  <dd>
                    <time dateTime={check.checkedAt}>{check.checkedAt}</time>
                  </dd>
                </div>
                <div>
                  <dt>Method</dt>
                  <dd>{check.method}</dd>
                </div>
                <div>
                  <dt>Source</dt>
                  <dd>{check.source}</dd>
                </div>
              </dl>
              <dl className="report-observations" aria-label="Observations">
                {check.observations.map(({ label, value }) => (
                  <div key={label}>
                    <dt>{label}</dt>
                    <dd>{value}</dd>
                  </div>
                ))}
              </dl>
              <p>
                <strong className="block">Limitation</strong>
                {check.limitation}
              </p>
              <p>
                <strong className="block">Next step</strong>
                {check.nextStep}
              </p>
            </section>
          ))}
          {report.notes && (
            <section className="report-check">
              <h3>Notes</h3>
              <p className="report-note-text">{report.notes}</p>
            </section>
          )}
        </section>
      )}
    </div>
  );
}
