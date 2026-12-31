"use client";

import { LocalWorkspace, fieldText, type LocalTool } from "./local-workspace";
import { CaptureResults } from "./capture-results";
import type { CaptureOutput } from "@/lib/local/analysis/capture";
import { runAnalysisWorker, runCapture } from "@/lib/local/analysis/run-worker";
import {
  mib,
  fileLimits,
  linkTypes,
  blockSizes,
  stepChoices,
  logLevels,
  type AnalysisJob,
} from "@/lib/local/analysis/jobs";

type Field = LocalTool["fields"][number];
type FileKind = keyof typeof fileLimits;

const limitLabel = (size: number) =>
  size >= mib ? size / mib + " MiB" : size / 1024 + " KiB";
function fileField(kind: FileKind, label: string, precedence: string): Field {
  return {
    name: "file",
    label,
    kind: "file",
    hint: precedence + " Limit " + limitLabel(fileLimits[kind]) + ".",
  };
}
function textField(label: string, example: string, maxLength = 100000): Field {
  return { name: "text", label, kind: "textarea", example, maxLength };
}
function textValue(form: FormData) {
  return fieldText(form, "text");
}
function getFileSource(form: FormData, kind: FileKind) {
  const file = form.get("file");
  if (!(file instanceof File) || !file.name) return undefined;
  const max = fileLimits[kind];
  if (file.size > max)
    throw new Error("Choose a file of " + limitLabel(max) + " or less.");
  return file;
}
async function getFile(form: FormData, kind: FileKind) {
  return getFileSource(form, kind)?.arrayBuffer();
}
async function requiredFile(form: FormData, kind: FileKind) {
  const file = await getFile(form, kind);
  if (!file) throw new Error("Choose a local file.");
  return file;
}
function tool(
  fields: Field[],
  prepare: (form: FormData) => AnalysisJob | Promise<AnalysisJob>,
  sensitive = true,
): LocalTool {
  return {
    fields,
    cancellable: true,
    sensitive,
    copyOnly: !sensitive,
    async run(form, signal) {
      return runAnalysisWorker(await prepare(form), signal);
    },
  };
}
function integer(value: string, min: number, max: number, label: string) {
  const input = value.trim();
  const number =
    /^\d+$/.test(input) || /^0x[a-f\d]+$/i.test(input) ? Number(input) : NaN;
  if (!Number.isSafeInteger(number) || number < min || number > max)
    throw new Error("Enter " + label + " from " + min + " to " + max + ".");
  return number;
}

const filePrecedence = "A selected file takes precedence over pasted text.";
const frameSample =
  "02 00 00 00 00 02 02 00 00 00 00 01 08 00\n45 00 00 1c 00 01 00 00 40 01 00 00 c0 00 02 01 c6 33 64 02\n08 00 00 00 00 01 00 01";
const sampleField: Field = {
  name: "sample",
  kind: "checkbox",
  label: "Use the built-in sample",
  hint: "The sample is used when no file is selected.",
};
const captureTool: LocalTool<CaptureOutput & { file?: File }> = {
  fields: [
    fileField(
      "capture",
      "PCAP or PCAPNG file",
      "Up to 100,000 packet records.",
    ),
    sampleField,
  ],
  cancellable: true,
  sensitive: true,
  async run(form, signal) {
    const file = getFileSource(form, "capture");
    if (!file && !form.has("sample")) {
      throw new Error("Choose a capture file or select the built-in sample.");
    }
    return { ...(await runCapture(file, signal)), file };
  },
};

const tools: Record<string, LocalTool> = {
  "packet-frame-decoder": tool(
    [
      {
        name: "link",
        label: "Frame format",
        kind: "select",
        choices: linkTypes,
      },
      textField("Hexadecimal frame", frameSample, 400000),
      fileField("frame", "Single frame file", filePrecedence),
    ],
    async (form) => ({
      kind: "frame",
      link: Number(fieldText(form, "link")),
      text: textValue(form),
      file: await getFile(form, "frame"),
    }),
  ),
  "hex-viewer": tool(
    [
      textField("Hexadecimal bytes", "4e 65 74 53 63 6f 70 65"),
      fileField("hex", "Binary file", filePrecedence),
      {
        name: "offset",
        label: "Byte offset",
        example: "0",
        hint: "Use decimal or hexadecimal, such as 128 or 0x80.",
      },
    ],
    async (form) => ({
      kind: "hex",
      offset: integer(
        fieldText(form, "offset"),
        0,
        fileLimits.hex - 1,
        "a byte offset",
      ),
      text: textValue(form),
      file: await getFile(form, "hex"),
    }),
  ),
  "entropy-inspector": tool(
    [
      textField("Text to measure", "NetScope"),
      fileField("entropy", "File to measure", filePrecedence),
      {
        name: "block",
        label: "Block size",
        kind: "select",
        choices: blockSizes,
      },
    ],
    async (form) => ({
      kind: "entropy",
      blockSize: Number(fieldText(form, "block")),
      text: textValue(form),
      file: await getFile(form, "entropy"),
    }),
  ),
  "x509-certificate-decoder": tool(
    [
      {
        name: "text",
        label: "Certificate PEM",
        kind: "textarea",
        maxLength: 65536,
      },
      fileField("certificate", "PEM or DER certificate file", filePrecedence),
    ],
    async (form) => ({
      kind: "certificate",
      text: textValue(form),
      file: await getFile(form, "certificate"),
    }),
  ),
  "file-inspector": tool(
    [
      fileField(
        "file",
        "File to inspect",
        "Check a file signature and SHA-256 on this device.",
      ),
    ],
    async (form) => ({ kind: "file", file: await requiredFile(form, "file") }),
  ),
  "string-ioc-extractor": tool(
    [
      textField(
        "Text to inspect",
        "Documentation example https://example.com and 192.0.2.10",
      ),
      fileField("strings", "File to inspect", filePrecedence),
      {
        name: "minimum",
        label: "Minimum ASCII string length",
        kind: "select",
        choices: [
          ["4", "4 bytes"],
          ["6", "6 bytes"],
          ["8", "8 bytes"],
        ],
      },
    ],
    async (form) => ({
      kind: "strings",
      minimum: Number(fieldText(form, "minimum")),
      text: textValue(form),
      file: await getFile(form, "strings"),
    }),
  ),
  "log-analyzer": tool(
    [
      textField(
        "Log text",
        "2026-01-01T08:00:00Z INFO Service started\n2026-01-01T08:10:00Z WARN Retry requested\n2026-01-01T08:11:00Z WARN Retry requested",
      ),
      fileField("log", "UTF-8 log file", filePrecedence),
      {
        name: "level",
        label: "Example severity",
        kind: "select",
        choices: logLevels.map((level) => [level, level]),
      },
      {
        name: "filter",
        label: "Example text filter",
        maxLength: 128,
        hint: "Filters examples and repeated messages without changing totals.",
      },
    ],
    async (form) => ({
      kind: "log",
      level:
        logLevels.find((level) => level === fieldText(form, "level")) ?? "All",
      filter: fieldText(form, "filter"),
      text: textValue(form),
      file: await getFile(form, "log"),
    }),
  ),
  "regex-tester": tool(
    [
      {
        name: "pattern",
        label: "Regular expression",
        example: "(?<name>\\w+)=([0-9]+)",
        maxLength: 1024,
        hint: "Enter the pattern without enclosing slashes.",
      },
      {
        name: "flags",
        label: "Regex flags",
        example: "g",
        maxLength: 8,
        hint: "Use g to look for every match.",
      },
      textField("Test text", "packets=12 dropped=2"),
    ],
    (form) => ({
      kind: "regex",
      pattern: fieldText(form, "pattern"),
      flags: fieldText(form, "flags").trim(),
      text: textValue(form),
    }),
  ),
  "data-pipeline": tool(
    [
      textField("Input text", "NetScope"),
      ...Array.from({ length: 4 }, (_, index): Field => ({
        name: "step" + index,
        label: "Step " + (index + 1),
        kind: "select",
        choices: stepChoices,
      })),
    ],
    (form) => ({
      kind: "pipeline",
      text: textValue(form),
      steps: [0, 1, 2, 3].flatMap((index) => {
        const step = stepChoices.find(
          ([value]) => value && value === fieldText(form, "step" + index),
        )?.[0];
        return step ? [step] : [];
      }),
    }),
    false,
  ),
  "har-analyzer": tool(
    [
      fileField(
        "har",
        "HAR file",
        "Up to 20,000 entries. Cookies, credentials, and payloads are withheld.",
      ),
      sampleField,
    ],
    async (form) => {
      const file = await getFile(form, "har");
      if (file) return { kind: "har", file };
      if (form.has("sample")) return { kind: "har", sample: true };
      throw new Error("Choose a HAR file or select the built-in sample.");
    },
  ),
};

export default function AnalysisWorkspace({ slug }: { slug: string }) {
  if (slug === "pcap-analyzer") {
    return (
      <LocalWorkspace
        key={slug}
        tool={captureTool}
        renderResult={({ file, ...output }) => (
          <CaptureResults initial={output} file={file} />
        )}
      />
    );
  }
  return <LocalWorkspace key={slug} tool={tools[slug]} />;
}
