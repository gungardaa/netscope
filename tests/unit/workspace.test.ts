import { describe, expect, it } from "vitest";
import {
  buildDefensiveReport,
  reportMarkdown,
} from "@/lib/local/defensive-report";
import {
  decodeWorkspace,
  emptyWorkspace,
  makeSavedResult,
} from "@/lib/local/workspace-data";

const id = "9e197431-cd35-4778-800c-3ec496519261";
const checkedAt = "2026-12-29T06:10:20.000Z";

describe("workspace serialization", () => {
  it("keeps favorites and summaries while discarding legacy recent IDs and extra properties", () => {
    const observation = {
      toolId: "S04" as const,
      validity: "Expired" as const,
      pem: "raw-certificate-marker",
    };
    const result = makeSavedResult({ checkedAt, observation }, id);
    const raw = JSON.stringify({
      favorites: ["S04", "S04", "/private-url"],
      recent: ["N05", "S04"],
      historyEnabled: true,
      history: [result, result],
      token: "private-marker",
    });
    expect(decodeWorkspace(raw)).toEqual({
      favorites: ["S04"],
      historyEnabled: true,
      history: [
        { id, checkedAt, observation: { toolId: "S04", validity: "Expired" } },
      ],
    });
    expect(JSON.stringify(result)).not.toContain("raw-certificate-marker");
  });

  it("rejects malformed storage and invalid or ineligible entries", () => {
    expect(decodeWorkspace("{")).toEqual(emptyWorkspace);
    expect(decodeWorkspace(null)).toEqual(emptyWorkspace);
    expect(
      decodeWorkspace(
        JSON.stringify({
          historyEnabled: "true",
          history: [
            {
              id,
              checkedAt,
              observation: { toolId: "A08", rawLog: "private" },
            },
            {
              id,
              checkedAt,
              observation: {
                toolId: "S02",
                observed: 251,
                warning: 0,
                uncertain: 0,
              },
            },
            {
              id,
              checkedAt,
              observation: {
                toolId: "N05",
                confirmed: true,
                elapsedMs: 25,
                statusCode: 503,
              },
            },
            {
              id,
              checkedAt: "/private-path",
              observation: { toolId: "S04", validity: "Expired" },
            },
          ],
        }),
      ),
    ).toEqual(emptyWorkspace);
  });
});

it("preserves partial status, observation time, source, and limits in both report formats", () => {
  const sample = makeSavedResult(
    {
      checkedAt,
      observation: {
        toolId: "N05",
        statusCode: 503,
        confirmed: false,
        elapsedMs: 125.52,
      },
    },
    id,
  )!;
  const report = buildDefensiveReport(
    [sample],
    "=2+2\n<script>alert(1)</script>",
  );
  expect(report.checks).toEqual([
    expect.objectContaining({
      checkedAt,
      source: "NetScope health endpoint",
      observations: [
        {
          label: "Result",
          value: "Partial result. Health response unconfirmed.",
        },
        { label: "HTTP status", value: "503" },
        { label: "Elapsed time", value: "125.5 ms" },
      ],
    }),
  ]);
  const markdown = reportMarkdown(report);
  expect(markdown).toContain(checkedAt);
  expect(markdown).toContain("**Limitation.**");
  expect(markdown).toContain("**Next step.**");
  expect(markdown).toContain("\n    =2+2\n    <script>alert(1)</script>\n");
});
