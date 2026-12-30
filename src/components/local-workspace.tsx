"use client";

import Image from "next/image";
import {
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
  type FormEvent,
} from "react";
import { ResultPanel, ToolForm } from "./tool-controls";
import { ResultFacts, ResultFindings, ResultTable } from "./result-data";
import type { Finding } from "@/lib/local/security-headers";
import type { ResultFreshness, ResultSource } from "@/lib/tools/results";
import type { HistoryObservation } from "@/lib/local/workspace-data";

type Choice = readonly [value: string, label: string];
type Field = {
  name: string;
  label: string;
  hint?: string;
} & (
  | {
      kind?: "text" | "textarea" | "password";
      example?: string;
      maxLength?: number;
    }
  | { kind: "select"; choices: readonly Choice[] }
  | { kind: "checkbox"; checked?: boolean }
  | { kind: "file" }
);

export type LocalOutput = {
  findings?: Finding[];
  facts?: ReadonlyArray<readonly [label: string, value: string]>;
  table?: { headers: string[]; rows: string[][] };
  tables?: { title: string; headers: string[]; rows: string[][] }[];
  text?: string;
  image?: string;
  warnings?: string[];
  source?: ResultSource;
  freshness?: ResultFreshness;
  orderedSteps?: { label: string; detail: string }[];
};

export type LocalTool = {
  fields: Field[];
  run: (
    values: FormData,
    signal: AbortSignal,
  ) => LocalOutput | Promise<LocalOutput>;
  cancellable?: boolean;
  sensitive?: boolean;
  copyOnly?: boolean;
  summarize?: (output: LocalOutput) => HistoryObservation | undefined;
};

export function fieldText(form: FormData, name: string) {
  const value = form.get(name);
  return typeof value === "string" ? value : "";
}

function LocalField({ field }: { field: Field }) {
  const { name, label, kind } = field;
  const id = "local-field-" + name;
  const describedBy = field.hint ? id + "-hint" : undefined;
  const attributes = { id, name, "aria-describedby": describedBy };
  return (
    <div className={kind === "checkbox" ? "local-check" : "field"}>
      {kind === "checkbox" ? (
        <label htmlFor={id}>
          <input
            {...attributes}
            type="checkbox"
            defaultChecked={field.checked}
          />
          {label}
        </label>
      ) : (
        <>
          <label htmlFor={id}>{label}</label>
          {kind === "file" ? (
            <input {...attributes} type="file" />
          ) : kind === "select" ? (
            <select {...attributes}>
              {field.choices.map(([value, text]) => (
                <option key={value} value={value}>
                  {text}
                </option>
              ))}
            </select>
          ) : kind === "textarea" ? (
            <textarea
              {...attributes}
              rows={4}
              defaultValue={field.example}
              spellCheck={false}
            />
          ) : (
            <input
              {...attributes}
              type={kind === "password" ? "password" : "text"}
              defaultValue={field.example}
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="off"
            />
          )}
        </>
      )}
      {field.hint && (
        <p className="field-hint" id={describedBy}>
          {field.hint}
        </p>
      )}
    </div>
  );
}

const subscribeToHydration = () => () => {};

export function LocalWorkspace({ tool }: { tool: LocalTool }) {
  const hydrated = useSyncExternalStore(
    subscribeToHydration,
    () => true,
    () => false,
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [completed, setCompleted] = useState<{
    output: LocalOutput;
    checkedAt: string;
  } | null>(null);
  const output = completed?.output;
  const summary = output ? tool.summarize?.(output) : undefined;
  const active = useRef<AbortController | null>(null);
  useEffect(
    () => () => {
      const controller = active.current;
      active.current = null;
      controller?.abort();
    },
    [],
  );

  function cancel() {
    const controller = active.current;
    if (!controller) return;
    active.current = null;
    controller.abort();
    setBusy(false);
    setNotice("Canceled.");
  }

  async function run(event: FormEvent<HTMLFormElement>) {
    if (active.current) return;
    const form = new FormData(event.currentTarget);
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setError("");
    setNotice("");
    setCompleted(null);
    try {
      for (const field of tool.fields) {
        if (
          field.kind === "file" ||
          field.kind === "checkbox" ||
          field.kind === "select"
        )
          continue;
        const limit =
          field.maxLength ?? (field.kind === "textarea" ? 100000 : 4096);
        if (fieldText(form, field.name).length > limit) {
          throw new Error(
            field.label +
              " supports up to " +
              limit.toLocaleString("en") +
              " characters.",
          );
        }
      }
      const result = await tool.run(form, controller.signal);
      controller.signal.throwIfAborted();
      setCompleted({ output: result, checkedAt: new Date().toISOString() });
    } catch (reason) {
      if (active.current === controller)
        setError(
          reason instanceof Error
            ? reason.message
            : "The operation could not be completed.",
        );
    } finally {
      if (active.current === controller) {
        active.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <>
      <div inert={!hydrated}>
        <ToolForm
          onSubmit={run}
          method="Runs in your browser"
          busy={busy}
          onCancel={tool.cancellable ? cancel : undefined}
          onReset={() => {
            setCompleted(null);
            setError("");
            setNotice("");
          }}
        >
          <fieldset disabled={busy}>
            {tool.fields.map((field) => (
              <LocalField key={field.name} field={field} />
            ))}
          </fieldset>
        </ToolForm>
      </div>
      {notice && (
        <p className="method" role="status">
          {notice}
        </p>
      )}
      {error && (
        <div role="alert" className="local-error">
          {error}
        </div>
      )}
      {output && (
        <ResultPanel
          result={{
            method: "local",
            status: "success",
            freshness: output.freshness,
            data: output,
            warnings: output.warnings,
            sources: output.source ? [output.source] : undefined,
          }}
          exportData={
            tool.sensitive || tool.copyOnly || output.image
              ? undefined
              : { ...output }
          }
          copyText={tool.sensitive ? undefined : output.text}
          history={
            summary && completed
              ? { observation: summary, checkedAt: completed.checkedAt }
              : undefined
          }
        >
          {output.facts && <ResultFacts items={output.facts} />}
          {output.findings && <ResultFindings items={output.findings} />}
          {output.table && <ResultTable {...output.table} />}
          {output.tables?.map(({ title, headers, rows }) => (
            <section
              className={
                headers.length === 2
                  ? "diagnostic-detail compact-table"
                  : "diagnostic-detail"
              }
              key={title}
            >
              <h3>{title}</h3>
              <ResultTable label={title} headers={headers} rows={rows} />
            </section>
          ))}
          {output.orderedSteps && (
            <ol className="route-steps" aria-label="Imported hop sequence">
              {output.orderedSteps.map(({ label, detail }, index) => (
                <li key={index}>
                  <strong>{label}</strong>
                  <p>{detail}</p>
                </li>
              ))}
            </ol>
          )}
          {output.text !== undefined &&
            (output.text ? (
              <pre className="local-output" tabIndex={0} aria-label="Output">
                {output.text}
              </pre>
            ) : (
              <p>Empty output.</p>
            ))}
          {output.image && (
            <div className="qr-result">
              <Image
                src={output.image}
                width={360}
                height={360}
                alt="Generated QR code"
                unoptimized
              />
              <a
                className="action"
                href={output.image}
                download="netscope-qr.png"
              >
                Download PNG
              </a>
            </div>
          )}
          {output.source?.url && (
            <a href={output.source.url} className="text-link">
              View source
            </a>
          )}
        </ResultPanel>
      )}
    </>
  );
}
