import { headerCheckRules } from "./security-headers";
import type { SavedResult } from "./workspace-data";

export const reportNotesLimit = 1500;

const details = {
  S01: {
    title: "Security Headers",
    source: "User-provided response headers",
    method: "Local policy review",
    limitation:
      "The supplied response represents one sample. Policies can vary by route and browser.",
    nextStep:
      "Review any missing, warning, or uncertain controls in the intended deployment.",
  },
  S02: {
    title: "Cookie Flag Inspector",
    source: "User-provided Set-Cookie headers",
    method: "Local attribute review",
    limitation:
      "The summary counts findings for the supplied cookies. Browser behavior depends on origin and context.",
    nextStep:
      "Review flagged cookies against their intended Secure, HttpOnly, and SameSite settings.",
  },
  S04: {
    title: "Certificate Expiry",
    source: "User-provided certificate",
    method: "Imported dates compared with this device’s clock",
    limitation:
      "Date validity alone says nothing about host identity, revocation, or chain trust.",
    nextStep:
      "Confirm the intended certificate and plan renewal before its expiry.",
  },
  N05: {
    title: "Connection Diagnostics",
    source: "NetScope health endpoint",
    method: "Browser request to NetScope",
    limitation:
      "One same-origin request reflects this browser at the time shown. Timing includes browser and server work.",
    nextStep:
      "Repeat the check if needed and compare only observations from similar conditions.",
  },
} as const;

export function describeResult(result: SavedResult) {
  const observation = result.observation;
  const meta = details[observation.toolId];
  const fields: [string, string][] = [];
  switch (observation.toolId) {
    case "S01":
      headerCheckRules.forEach((rule, index) => {
        fields.push([rule, observation.statuses[index]]);
      });
      break;
    case "S02":
      fields.push(
        [
          "Cookies reviewed",
          String(
            observation.observed + observation.warning + observation.uncertain,
          ),
        ],
        ["Observed", String(observation.observed)],
        ["Warnings", String(observation.warning)],
        ["Uncertain", String(observation.uncertain)],
      );
      break;
    case "S04":
      fields.push(["Validity at time of review", observation.validity]);
      break;
    case "N05":
      fields.push(
        [
          "Result",
          observation.confirmed
            ? "Health response confirmed"
            : "Partial result. Health response unconfirmed.",
        ],
        ["HTTP status", String(observation.statusCode)],
        ["Elapsed time", observation.elapsedMs.toFixed(1) + " ms"],
      );
      break;
  }
  return {
    toolId: observation.toolId,
    ...meta,
    checkedAt: result.checkedAt,
    observations: fields.map(([label, value]) => ({ label, value })),
  };
}

export function buildDefensiveReport(
  results: readonly SavedResult[],
  notes: string,
) {
  return {
    title: "NetScope Defensive Report",
    checks: results.map(describeResult),
    notes: notes
      .slice(0, reportNotesLimit)
      .replace(/\r\n?/g, "\n")
      .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "")
      .trim(),
  };
}

export function reportMarkdown(
  report: ReturnType<typeof buildDefensiveReport>,
) {
  const sections = report.checks.map((check) =>
    [
      "## " + check.title,
      "",
      "- Checked (UTC): " + check.checkedAt,
      "- Method: " + check.method,
      "- Source: " + check.source,
      "",
      "### Observations",
      "",
      ...check.observations.map(
        ({ label, value }) => "- " + label + ": " + value,
      ),
      "",
      "**Limitation.** " + check.limitation,
      "",
      "**Next step.** " + check.nextStep,
    ].join("\n"),
  );
  if (report.notes) {
    sections.push(
      "## Notes\n\n" +
        report.notes
          .split("\n")
          .map((line) => "    " + line)
          .join("\n"),
    );
  }
  return ["# " + report.title, ...sections].join("\n\n") + "\n";
}
