"use client";

import {
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
  type FormEvent,
} from "react";
import { ecosystems, type SecurityResult } from "@/lib/tools/security-results";
import { resolvers } from "@/lib/network/types";
import { fieldText } from "./local-workspace";
import { ResultFacts, ResultFindings, ResultTable } from "./result-data";
import { ResultPanel, ToolForm } from "./tool-controls";
import type { directNpmPackages } from "@/lib/local/dependency-file";

const tools = {
  "dns-security-hygiene": [
    "dns",
    "NetScope sends the DNS name and record types to the selected public resolver.",
  ],
  "email-security-records": [
    "email",
    "NetScope sends the domain and any supplied DKIM selector as DNS questions to the selected public resolver.",
  ],
  "package-advisory-check": [
    "package",
    "NetScope sends one package name, ecosystem, and exact version to OSV. A selected lockfile stays in this browser.",
  ],
  "cve-lookup": [
    "cve",
    "NetScope sends the exact CVE ID to the NIST National Vulnerability Database.",
  ],
  "kev-epss-lookup": [
    "priority",
    "NetScope checks the public CISA catalog and sends the exact CVE ID to FIRST.",
  ],
  "https-redirect-inspector": [
    "redirects",
    "NetScope sends HTTPS or HTTP HEAD requests. Each hop must be approved by the operator.",
  ],
  "security-contact-policy": [
    "contact",
    "NetScope reads the approved HTTPS /.well-known/security.txt endpoint for this domain.",
  ],
} as const;
const subscribe = () => () => {};
const fieldId = (name: string) => "security-" + name;

export default function SecurityLookupWorkspace({ slug }: { slug: string }) {
  const [mode, disclosure] = tools[slug as keyof typeof tools];
  const isDns = mode === "dns" || mode === "email";
  const isWebsite = mode === "redirects" || mode === "contact";
  const hydrated = useSyncExternalStore(
    subscribe,
    () => true,
    () => false,
  );
  const [result, setResult] = useState<SecurityResult | null>(null);
  const [packages, setPackages] = useState<
    ReturnType<typeof directNpmPackages>
  >([]);
  const [selected, setSelected] = useState("");
  const [importStatus, setImportStatus] = useState("");
  const [importError, setImportError] = useState("");
  const [importing, setImporting] = useState(false);
  const [busy, setBusy] = useState(false);
  const [canceled, setCanceled] = useState(false);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);

  async function readFile(file: File | undefined) {
    setSelected("");
    setPackages([]);
    setImportError("");
    setImportStatus("");
    if (!file) return;
    setImporting(true);
    try {
      if (file.size > 2 * 1024 * 1024)
        throw new Error("Choose a lockfile of 2 MiB or less.");
      const { directNpmPackages } = await import("@/lib/local/dependency-file");
      const parsed = directNpmPackages(await file.text());
      setPackages(parsed);
      setImportStatus(
        "Choose a package from " +
          parsed.length +
          " supported direct dependencies.",
      );
    } catch (error) {
      setImportError(
        error instanceof Error
          ? error.message
          : "The lockfile could not be read.",
      );
    } finally {
      setImporting(false);
    }
  }

  async function run(event: FormEvent<HTMLFormElement>) {
    if (controller.current) return;
    const form = new FormData(event.currentTarget);
    const coordinates =
      selected === "" ? undefined : packages[Number(selected)];
    const values = isDns
      ? {
          domain: fieldText(form, "domain"),
          resolver: fieldText(form, "resolver"),
          selector: mode === "email" ? fieldText(form, "selector") : undefined,
        }
      : mode === "package"
        ? coordinates
          ? { ecosystem: "npm", ...coordinates }
          : {
              ecosystem: fieldText(form, "ecosystem"),
              name: fieldText(form, "name"),
              version: fieldText(form, "version"),
            }
        : isWebsite
          ? { target: fieldText(form, "target") }
          : { cve: fieldText(form, "cve") };
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setCanceled(false);
    setResult(null);
    try {
      const response = await fetch(
        isWebsite ? "/api/security/website" : "/api/security",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          credentials: "same-origin",
          cache: "no-store",
          redirect: "error",
          body: JSON.stringify({ mode, ...values }),
          signal: AbortSignal.any([current.signal, AbortSignal.timeout(9000)]),
        },
      );
      const data = (await response.json().catch((error: unknown) => {
        if (error instanceof SyntaxError) return null;
        throw error;
      })) as SecurityResult | null;
      if (current.signal.aborted) return;
      if (
        !data ||
        typeof data !== "object" ||
        !["success", "partial", "failed", "unavailable"].includes(
          data.status,
        ) ||
        !("data" in data || "error" in data)
      ) {
        if (response.status === 429) {
          const retryAfter = response.headers.get("Retry-After") ?? "";
          setResult({
            status: "failed",
            method: isWebsite ? "server" : "provider",
            error: {
              code: "rate_limited",
              message: "NetScope is rate-limiting requests.",
              retryAfterSeconds: /^\d{1,5}$/.test(retryAfter)
                ? Math.min(86400, Number(retryAfter))
                : undefined,
            },
          });
          return;
        }
        throw new Error("Invalid response");
      }
      setResult(data);
    } catch (error) {
      if (current.signal.aborted) return;
      const timeout = error instanceof Error && error.name === "TimeoutError";
      setResult({
        status: "failed",
        method: isWebsite ? "server" : "provider",
        error: {
          code: timeout ? "timeout" : "unavailable",
          message: timeout
            ? "The lookup timed out."
            : "NetScope could not load a usable lookup response.",
        },
      });
    } finally {
      if (controller.current === current) {
        controller.current = null;
        setBusy(false);
      }
    }
  }
  function cancel() {
    const current = controller.current;
    if (!current) return;
    controller.current = null;
    current.abort();
    setBusy(false);
    setCanceled(true);
  }

  const input = (
    name: string,
    label: string,
    placeholder: string,
    maxLength: number,
    required = true,
  ) => (
    <div className="field">
      <label htmlFor={fieldId(name)}>{label}</label>
      <input
        id={fieldId(name)}
        name={name}
        autoComplete="off"
        autoCapitalize="off"
        spellCheck={false}
        placeholder={placeholder}
        maxLength={maxLength}
        required={required}
      />
    </div>
  );
  return (
    <>
      <div inert={!hydrated}>
        <ToolForm
          onSubmit={run}
          method={disclosure}
          busy={busy}
          onCancel={cancel}
          onReset={
            importing
              ? undefined
              : () => {
                  setResult(null);
                  setCanceled(false);
                  setPackages([]);
                  setSelected("");
                  setImportStatus("");
                  setImportError("");
                }
          }
        >
          <fieldset disabled={busy}>
            {isDns ? (
              <>
                {input("domain", "Domain", "example.com", 1024)}
                <div className="field">
                  <label htmlFor={fieldId("resolver")}>Public resolver</label>
                  <select id={fieldId("resolver")} name="resolver">
                    {Object.entries(resolvers).map(([key, value]) => (
                      <option key={key} value={key}>
                        {value.name}
                      </option>
                    ))}
                  </select>
                </div>
                {mode === "email" &&
                  input(
                    "selector",
                    "DKIM selector (optional)",
                    "selector1",
                    63,
                    false,
                  )}
              </>
            ) : mode === "package" ? (
              <>
                <div className="field">
                  <label htmlFor={fieldId("lockfile")}>
                    npm package-lock.json (optional)
                  </label>
                  <input
                    id={fieldId("lockfile")}
                    type="file"
                    accept=".json,application/json"
                    disabled={importing}
                    onChange={(event) => void readFile(event.target.files?.[0])}
                  />
                  {importing && <p role="status">Reading dependency file…</p>}
                  {importStatus && <p role="status">{importStatus}</p>}
                  {importError && <p role="alert">{importError}</p>}
                </div>
                {!!packages.length && (
                  <div className="field">
                    <label htmlFor={fieldId("package")}>
                      Package from lockfile
                    </label>
                    <select
                      value={selected}
                      id={fieldId("package")}
                      onChange={(event) => setSelected(event.target.value)}
                    >
                      <option value="">Enter coordinates manually</option>
                      {packages.map(({ name, version }, index) => (
                        <option key={name} value={index}>
                          {name} ({version})
                        </option>
                      ))}
                    </select>
                  </div>
                )}
                {selected === "" && (
                  <>
                    <div className="field">
                      <label htmlFor={fieldId("ecosystem")}>Ecosystem</label>
                      <select id={fieldId("ecosystem")} name="ecosystem">
                        {ecosystems.map((name) => (
                          <option key={name}>{name}</option>
                        ))}
                      </select>
                    </div>
                    {input(
                      "name",
                      "Package name",
                      "Package name in its ecosystem",
                      220,
                    )}
                    {input("version", "Exact version", "1.2.3", 128)}
                  </>
                )}
              </>
            ) : isWebsite ? (
              input(
                "target",
                mode === "contact" ? "Approved domain" : "Approved URL",
                mode === "contact" ? "example.com" : "https://example.com/",
                2048,
              )
            ) : (
              input("cve", "CVE ID", "CVE-YYYY-NNNN", 21)
            )}
          </fieldset>
        </ToolForm>
      </div>
      {canceled && <p role="status">Lookup canceled.</p>}
      {result && (
        <ResultPanel
          result={result}
          exportData={"data" in result ? { ...result.data } : undefined}
        >
          {"data" in result && (
            <>
              {result.data.facts && <ResultFacts items={result.data.facts} />}
              {result.data.findings && (
                <ResultFindings items={result.data.findings} />
              )}
              {result.data.table && <ResultTable {...result.data.table} />}
              {result.data.links?.length ? (
                <ul className="findings" aria-label="Advisory sources">
                  {result.data.links.map(({ url, label }) => (
                    <li key={url}>
                      <a className="text-link" href={url}>
                        {label}
                      </a>
                    </li>
                  ))}
                </ul>
              ) : null}
            </>
          )}
        </ResultPanel>
      )}
    </>
  );
}
