import * as z from "zod/mini";

export const workspaceKey = "netscope-workspace-v1";
export const historyLimit = 30;

const toolId = z.string().check(z.regex(/^[A-Z]\d{2}$/));
const findingStatus = z.enum(["Observed", "Missing", "Warning", "Uncertain"]);
const count = z.int().check(z.minimum(0), z.maximum(250));
const observation = z.discriminatedUnion("toolId", [
  z.object({
    toolId: z.literal("S01"),
    statuses: z.array(findingStatus).check(z.length(6)),
  }),
  z
    .object({
      toolId: z.literal("S02"),
      observed: count,
      warning: count,
      uncertain: count,
    })
    .check(
      z.refine((item) => {
        const total = item.observed + item.warning + item.uncertain;
        return total > 0 && total <= 250;
      }),
    ),
  z.object({
    toolId: z.literal("S04"),
    validity: z.enum(["Within validity period", "Not yet valid", "Expired"]),
  }),
  z
    .object({
      toolId: z.literal("N05"),
      statusCode: z.int().check(z.minimum(100), z.maximum(599)),
      elapsedMs: z.number().check(z.minimum(0)),
      confirmed: z.boolean(),
    })
    .check(
      z.refine(
        (item) =>
          !item.confirmed || (item.statusCode >= 200 && item.statusCode < 300),
      ),
    ),
]);

const measurement = z.object({
  checkedAt: z.iso.datetime(),
  observation,
});
const savedResult = z.extend(measurement, { id: z.uuid() });

export type HistoryObservation = z.infer<typeof observation>;
export type HistoryMeasurement = z.infer<typeof measurement>;
export type SavedResult = z.infer<typeof savedResult>;
export type WorkspaceData = {
  favorites: string[];
  historyEnabled: boolean;
  history: SavedResult[];
};

export const emptyWorkspace: WorkspaceData = {
  favorites: [],
  historyEnabled: false,
  history: [],
};

function readList<T>(value: unknown, schema: z.ZodMiniType<T>, limit: number) {
  return Array.isArray(value)
    ? value.slice(0, limit).flatMap((item: unknown) => {
        const result = schema.safeParse(item);
        return result.success ? [result.data] : [];
      })
    : [];
}

export function decodeWorkspace(raw: string | null): WorkspaceData {
  if (!raw || raw.length > 32_768) return emptyWorkspace;
  try {
    const data: unknown = JSON.parse(raw);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      return emptyWorkspace;
    }
    const record = data as Record<string, unknown>;
    const history = readList(record.history, savedResult, historyLimit);
    return {
      favorites: [...new Set(readList(record.favorites, toolId, 100))],
      historyEnabled: record.historyEnabled === true,
      history: history.filter(
        (item, index) =>
          history.findIndex((candidate) => candidate.id === item.id) === index,
      ),
    };
  } catch {
    return emptyWorkspace;
  }
}

export function makeSavedResult(value: HistoryMeasurement, id: string) {
  const result = savedResult.safeParse({ ...value, id });
  return result.success ? result.data : undefined;
}
