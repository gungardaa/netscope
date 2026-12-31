export const mib = 1024 * 1024;
export const fileLimits = {
  capture: 16 * mib,
  frame: 128 * 1024,
  hex: 16 * mib,
  entropy: 16 * mib,
  certificate: 64 * 1024,
  file: 16 * mib,
  strings: 8 * mib,
  log: 4 * mib,
  har: 8 * mib,
} as const;

export const linkTypes = [
  ["1", "Ethernet"],
  ["101", "Raw IPv4 or IPv6"],
  ["113", "Linux cooked v1"],
  ["276", "Linux cooked v2"],
] as const;

export const blockSizes = [
  ["1024", "1 KiB"],
  ["256", "256 bytes"],
  ["4096", "4 KiB"],
  ["16384", "16 KiB"],
] as const;

export const logLevels = [
  "All",
  "Error",
  "Warning",
  "Info",
  "Debug",
  "Unknown",
] as const;
export type LogLevel = (typeof logLevels)[number];
export const stepChoices = [
  ["", "Skip step"],
  ["trim", "Trim whitespace"],
  ["lowercase", "Lowercase"],
  ["uppercase", "Uppercase"],
  ["base64-encode", "Encode Base64"],
  ["base64-decode", "Decode Base64"],
  ["hex-encode", "Encode Hex"],
  ["hex-decode", "Decode Hex"],
  ["url-encode", "Encode URL component"],
  ["url-decode", "Decode URL component"],
  ["json-format", "Format JSON"],
  ["json-minify", "Minify JSON"],
  ["defang", "Defang indicators"],
  ["refang", "Refang indicators"],
] as const;
export type PipelineStep = Exclude<(typeof stepChoices)[number][0], "">;

type ByteInput = { text: string; file?: ArrayBuffer };
type FileInput = { file: ArrayBuffer };
export type CaptureFilters = {
  protocol?: string;
  conversation?: string;
  time?: { captureStart: number; from?: number; to?: number };
};
export type AnalysisJob =
  | ({ kind: "capture"; filters?: CaptureFilters } & (
      FileInput | { sample: true }
    ))
  | ({ kind: "frame"; link: number } & ByteInput)
  | ({ kind: "hex"; offset: number } & ByteInput)
  | ({ kind: "entropy"; blockSize: number } & ByteInput)
  | ({ kind: "certificate" } & ByteInput)
  | ({ kind: "file" } & FileInput)
  | ({ kind: "strings"; minimum: number } & ByteInput)
  | ({ kind: "log"; level: LogLevel; filter: string } & ByteInput)
  | { kind: "regex"; pattern: string; flags: string; text: string }
  | { kind: "pipeline"; steps: PipelineStep[]; text: string }
  | ({ kind: "har" } & (FileInput | { sample: true }));
