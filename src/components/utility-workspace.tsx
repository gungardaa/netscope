"use client";

import { LocalWorkspace, fieldText, type LocalTool } from "./local-workspace";
import {
  decodeJwt,
  generatePassword,
  guidePassword,
  hashBytes,
  inspectUuid,
  passwordGroups,
} from "@/lib/local/crypto-tools";
import { encodingOptions, transformEncoding, utf8 } from "@/lib/local/encoding";
import { formatJson } from "@/lib/local/json";
import { describeTime } from "@/lib/local/timestamps";
import type { compareLines } from "@/lib/local/text-diff";

const diffWorkerResult = (original: string, modified: string) =>
  new Promise<ReturnType<typeof compareLines>>((resolve, reject) => {
    const worker = new Worker(
      new URL("../lib/local/text-diff.worker.ts", import.meta.url),
    );
    const timeout = window.setTimeout(() => {
      worker.terminate();
      reject(new Error("The comparison timed out. Compare smaller sections."));
    }, 5000);
    function cleanup() {
      window.clearTimeout(timeout);
      worker.terminate();
    }
    worker.onmessage = ({
      data,
    }: MessageEvent<
      { result: ReturnType<typeof compareLines> } | { error: string }
    >) => {
      cleanup();
      if ("error" in data) reject(new Error(data.error));
      else resolve(data.result);
    };
    worker.onerror = worker.onmessageerror = () => {
      cleanup();
      reject(new Error("The browser could not finish the comparison."));
    };
    worker.postMessage({ original, modified });
  });

const tools: Record<string, LocalTool> = {
  "password-generator": {
    copyOnly: true,
    fields: [
      {
        name: "length",
        label: "Password length",
        example: "24",
        hint: "Choose 1 to 128 characters with room for every selected group.",
      },
      {
        name: "lower",
        label: "Lowercase letters",
        kind: "checkbox",
        checked: true,
      },
      {
        name: "upper",
        label: "Uppercase letters",
        kind: "checkbox",
        checked: true,
      },
      { name: "digits", label: "Digits", kind: "checkbox", checked: true },
      { name: "symbols", label: "Symbols", kind: "checkbox", checked: true },
    ],
    run(form) {
      const length = fieldText(form, "length").trim();
      if (!/^\d{1,3}$/.test(length))
        throw new Error("Enter a whole number between 1 and 128.");
      const groups = (
        Object.keys(passwordGroups) as (keyof typeof passwordGroups)[]
      ).filter((group) => form.has(group));
      return { text: generatePassword(Number(length), groups) };
    },
  },
  "password-strength-guide": {
    sensitive: true,
    fields: [
      {
        name: "password",
        label: "Password",
        kind: "password",
        maxLength: 256,
        hint: "The guide checks length and common patterns on this device.",
      },
    ],
    run(form) {
      const result = guidePassword(fieldText(form, "password"));
      return {
        facts: [
          ["Characters", String(result.length)],
          [
            "Pattern check",
            result.warnings.length
              ? "Suggestions found"
              : "No common patterns found by this guide",
          ],
        ],
        warnings: result.warnings,
      };
    },
  },
  "hash-generator": {
    fields: [
      {
        name: "algorithm",
        label: "Algorithm",
        kind: "select",
        choices: [
          ["SHA-256", "SHA-256"],
          ["SHA-384", "SHA-384"],
          ["SHA-512", "SHA-512"],
        ],
      },
      { name: "text", label: "Text to hash", kind: "textarea", example: "abc" },
      {
        name: "file",
        label: "File to hash",
        kind: "file",
        hint: "The selected file takes precedence over text. Limit 16 MiB.",
      },
    ],
    async run(form) {
      const file = form.get("file");
      const hasFile = file instanceof File && file.name !== "";
      if (hasFile && file.size > 16 * 1024 * 1024)
        throw new Error("Choose a file of 16 MiB or less.");
      const bytes = hasFile
        ? await file.arrayBuffer()
        : utf8(fieldText(form, "text"));
      const algorithm = fieldText(form, "algorithm");
      return {
        facts: [
          ["Algorithm", algorithm],
          ["Input", hasFile ? "File" : "UTF-8 text"],
          ["Bytes", String(bytes.byteLength)],
        ],
        text: await hashBytes(bytes, algorithm),
      };
    },
  },
  "jwt-decoder": {
    sensitive: true,
    fields: [
      {
        name: "token",
        label: "JWT",
        kind: "textarea",
        maxLength: 32768,
        hint: "Paste a three-part compact JWT. Decoded claims are unverified.",
      },
    ],
    run(form) {
      const result = decodeJwt(fieldText(form, "token"));
      return {
        facts: [
          ["Verification", "Unverified"],
          ["Signature", result.hasSignature ? "Present" : "Absent"],
          ...result.timestamps,
        ],
        text: "Header\n" + result.header + "\n\nPayload\n" + result.payload,
      };
    },
  },
  "encode-decode": {
    fields: [
      {
        name: "format",
        label: "Format",
        kind: "select",
        choices: encodingOptions,
      },
      {
        name: "direction",
        label: "Operation",
        kind: "select",
        choices: [
          ["encode", "Encode"],
          ["decode", "Decode"],
        ],
      },
      {
        name: "bytes",
        label: "Byte representation",
        kind: "select",
        choices: [
          ["text", "UTF-8 text"],
          ["hex", "Hex bytes"],
        ],
        hint: "For binary encodings, this sets the input when encoding and the output when decoding.",
      },
      {
        name: "text",
        label: "Input",
        kind: "textarea",
        example: "hello",
        maxLength: 32768,
      },
    ],
    run(form) {
      return {
        text: transformEncoding(
          fieldText(form, "text"),
          fieldText(form, "format"),
          fieldText(form, "direction") === "decode",
          fieldText(form, "bytes") === "hex",
        ),
      };
    },
  },
  "qr-code-generator": {
    fields: [
      {
        name: "text",
        label: "Text or URL",
        kind: "textarea",
        example: "https://example.com",
        maxLength: 1000,
        hint: "Up to 1,000 UTF-8 bytes. The text is encoded locally.",
      },
    ],
    async run(form) {
      const text = fieldText(form, "text");
      const length = utf8(text).length;
      if (!length || length > 1000)
        throw new Error("Enter between 1 and 1,000 UTF-8 bytes.");
      const { toDataURL } = await import("qrcode");
      return {
        facts: [["UTF-8 bytes", String(length)]],
        image: await toDataURL(text, {
          width: 360,
          margin: 4,
          errorCorrectionLevel: "M",
        }),
      };
    },
  },
  "json-formatter-validator": {
    fields: [
      {
        name: "mode",
        label: "Operation",
        kind: "select",
        choices: [
          ["pretty", "Pretty print"],
          ["minify", "Minify"],
          ["validate", "Validate"],
        ],
      },
      {
        name: "text",
        label: "JSON",
        kind: "textarea",
        example: '{"network":"192.0.2.0/24","active":true}',
      },
    ],
    run(form) {
      const mode = fieldText(form, "mode");
      const text = formatJson(fieldText(form, "text"), mode !== "pretty");
      return mode === "validate"
        ? { facts: [["Validation", "Valid JSON"]] }
        : { text };
    },
  },
  "text-diff": {
    fields: [
      {
        name: "original",
        label: "Original text",
        kind: "textarea",
        example: "alpha\nbeta\n",
      },
      {
        name: "modified",
        label: "Modified text",
        kind: "textarea",
        example: "alpha\ngamma\n",
        hint: "Compares by line. Each input supports up to 100,000 characters.",
      },
    ],
    async run(form) {
      const result = await diffWorkerResult(
        fieldText(form, "original"),
        fieldText(form, "modified"),
      );
      return {
        facts: [
          ["Lines added", String(result.added)],
          ["Lines removed", String(result.removed)],
          ["Lines unchanged", String(result.unchanged)],
        ],
        text: result.added || result.removed ? result.text : "No differences.",
      };
    },
  },
  "timestamp-converter": {
    fields: [
      {
        name: "format",
        label: "Input format",
        kind: "select",
        choices: [
          ["seconds", "Unix seconds"],
          ["ms", "Unix milliseconds"],
          ["iso", "ISO date or timestamp"],
        ],
      },
      {
        name: "input",
        label: "Timestamp",
        example: "1700000000",
        hint: "For ISO times, include Z or an offset like +07:00. Date-only inputs use UTC.",
      },
      {
        name: "zone",
        label: "Display time zone",
        hint: "For example, Asia/Jakarta. Leave blank to use your browser time zone.",
      },
    ],
    run(form) {
      const result = describeTime(
        fieldText(form, "input"),
        fieldText(form, "format"),
        fieldText(form, "zone"),
      );
      return {
        facts: [
          ["Unix seconds", result.seconds],
          ["Unix milliseconds", result.milliseconds],
          ["UTC (ISO 8601)", result.utc],
          [result.zone, result.local],
        ],
      };
    },
  },
  "uuid-generator-inspector": {
    fields: [
      {
        name: "mode",
        label: "Operation",
        kind: "select",
        choices: [
          ["generate", "Generate UUID v4"],
          ["inspect", "Inspect a UUID"],
        ],
      },
      {
        name: "quantity",
        label: "Quantity to generate",
        example: "1",
        hint: "Generate 1 to 100 random UUIDs.",
      },
      {
        name: "uuid",
        label: "UUID to inspect",
        hint: "Used only for Inspect a UUID.",
      },
    ],
    run(form) {
      if (fieldText(form, "mode") === "inspect") {
        const result = inspectUuid(fieldText(form, "uuid"));
        return {
          facts: [
            ["UUID", result.uuid],
            ["Variant", result.variant],
            ["Version", result.version],
          ],
        };
      }
      const quantity = fieldText(form, "quantity").trim();
      if (
        !/^\d{1,3}$/.test(quantity) ||
        Number(quantity) < 1 ||
        Number(quantity) > 100
      )
        throw new Error("Enter a quantity from 1 to 100.");
      if (!globalThis.crypto?.randomUUID)
        throw new Error(
          "UUID generation requires HTTPS or a localhost connection.",
        );
      return {
        text: Array.from({ length: Number(quantity) }, () =>
          crypto.randomUUID(),
        ).join("\n"),
      };
    },
  },
};

export default function UtilityWorkspace({ slug }: { slug: string }) {
  return <LocalWorkspace tool={tools[slug]} />;
}
