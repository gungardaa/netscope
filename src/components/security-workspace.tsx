"use client";

import { LocalWorkspace, fieldText, type LocalTool } from "./local-workspace";
import {
  inspectCookies,
  inspectHeaders,
  inspectIndicators,
} from "@/lib/local/security-headers";
import { inspectUrl } from "@/lib/local/security-url";

const headers = {
  name: "input",
  label: "Response headers",
  kind: "textarea",
  maxLength: 65536,
  hint: "Paste one response with one header per line. Values stay in your browser.",
} as const;

function localText(
  field: LocalTool["fields"][number],
  run: (value: string) => ReturnType<LocalTool["run"]>,
): LocalTool {
  return {
    sensitive: true,
    fields: [field],
    run: (form) => run(fieldText(form, field.name)),
  };
}

const tools: Record<string, LocalTool> = {
  "security-headers": {
    ...localText(headers, (value) => ({ findings: inspectHeaders(value) })),
    summarize: ({ findings = [] }) => ({
      toolId: "S01",
      statuses: findings.map(({ status }) => status),
    }),
  },
  "cookie-flag-inspector": {
    ...localText(
      {
        ...headers,
        label: "Set-Cookie headers",
        hint: "Paste one Set-Cookie line per cookie. Results omit cookie values and names.",
      },
      (value) => ({ findings: inspectCookies(value) }),
    ),
    summarize: ({ findings = [] }) => ({
      toolId: "S02",
      observed: findings.filter(({ status }) => status === "Observed").length,
      warning: findings.filter(({ status }) => status === "Warning").length,
      uncertain: findings.filter(({ status }) => status === "Uncertain").length,
    }),
  },
  "waf-cdn-indicators": localText(headers, (value) => ({
    findings: inspectIndicators(value, "cdn"),
  })),
  "web-technology-indicators": localText(headers, (value) => ({
    findings: inspectIndicators(value, "technology"),
  })),
  "url-safety-inspector": localText(
    {
      name: "input",
      label: "URL or text",
      kind: "textarea",
      maxLength: 8192,
      hint: "The first URL is parsed locally. Credentials, paths, queries, and fragments are withheld.",
    },
    inspectUrl,
  ),
  "certificate-expiry": {
    sensitive: true,
    summarize: ({ facts }) => {
      const validity = facts?.find(([label]) => label === "Validity")?.[1];
      if (
        validity === "Within validity period" ||
        validity === "Expired" ||
        validity === "Not yet valid"
      ) {
        return { toolId: "S04", validity };
      }
    },
    fields: [
      {
        name: "pem",
        label: "Certificate PEM",
        kind: "textarea",
        maxLength: 65536,
      },
      {
        name: "file",
        label: "Certificate file",
        kind: "file",
        hint: "A PEM file takes precedence over pasted text. Limit 64 KiB.",
      },
    ],
    async run(form) {
      const file = form.get("file");
      if (file instanceof File && file.name && file.size > 65536)
        throw new Error("Choose a PEM file of 64 KiB or less.");
      const { readCertificate } = await import("@/lib/local/certificates");
      const result = await readCertificate(
        file instanceof File && file.name
          ? await file.text()
          : fieldText(form, "pem"),
      );
      return {
        freshness: "imported",
        facts: [
          ["Validity", result.status],
          ["Not before (UTC)", result.notBefore],
          ["Not after (UTC)", result.notAfter],
          ["Days until expiry", result.daysRemaining.toFixed(2)],
          ["SHA-256 fingerprint", result.fingerprint],
        ],
        findings: [
          {
            rule: "Certificate validity window",
            status:
              result.status === "Within validity period"
                ? "Observed"
                : "Warning",
            evidence: result.status + " at the time on this device.",
            action:
              "Confirm the intended certificate and plan renewal before expiry.",
            limit:
              "This compares imported dates to your device clock. Host identity, revocation, and chain trust remain unverified.",
          },
        ],
      };
    },
  },
  "configuration-review": {
    sensitive: true,
    fields: [
      {
        name: "kind",
        label: "Configuration type",
        kind: "select",
        choices: [
          ["compose", "Docker Compose"],
          ["kubernetes", "Kubernetes workload"],
          ["iam", "AWS IAM policy"],
        ],
      },
      {
        name: "input",
        label: "JSON or YAML configuration",
        kind: "textarea",
        hint: "Checks selected privilege, host-sharing, mount, and wildcard rules. Limit 100,000 characters.",
      },
    ],
    async run(form) {
      const kind = fieldText(form, "kind");
      if (kind !== "compose" && kind !== "kubernetes" && kind !== "iam")
        throw new Error("Choose a supported configuration type.");
      const { reviewConfig } = await import("@/lib/local/security-config");
      const findings = reviewConfig(fieldText(form, "input"), kind);
      return {
        findings,
        warnings:
          findings.length >= 120
            ? [
                "Showing the first 120 findings. Split the input to review more.",
              ]
            : undefined,
      };
    },
  },
  "exposure-report-import": {
    sensitive: true,
    fields: [
      {
        name: "file",
        label: "Nmap XML report",
        kind: "file",
        hint: "Use an authorized report you already have. Limit 1 MiB.",
      },
      {
        name: "input",
        label: "Or paste Nmap XML",
        kind: "textarea",
        maxLength: 1024 * 1024,
      },
    ],
    async run(form) {
      const file = form.get("file");
      if (file instanceof File && file.name && file.size > 1024 * 1024)
        throw new Error("Choose a report of 1 MiB or less.");
      const { readExposureReport } =
        await import("@/lib/local/exposure-report");
      return readExposureReport(
        file instanceof File && file.name
          ? await file.text()
          : fieldText(form, "input"),
      );
    },
  },
};

export default function SecurityWorkspace({ slug }: { slug: string }) {
  return <LocalWorkspace key={slug} tool={tools[slug]} />;
}
