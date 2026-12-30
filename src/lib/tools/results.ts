export type ToolMethod = "local" | "browser-request" | "provider" | "server";

export type ResultFreshness = "observed" | "cached" | "imported";

export type ResultSource = {
  name: string;
  url?: string;
  observedAt?: string;
  status?: "success" | "empty" | "unavailable" | "failed";
};

export type ToolError = {
  code:
    | "invalid_input"
    | "not_permitted"
    | "too_large"
    | "rate_limited"
    | "upstream_failure"
    | "unavailable"
    | "timeout";
  message: string;
  retryAfterSeconds?: number;
};

export type ToolResult<T> = {
  method: ToolMethod;
  freshness?: ResultFreshness;
  observedAt?: string;
  sources?: readonly ResultSource[];
  warnings?: readonly string[];
} & (
  | { status: "success" | "partial"; data: T }
  | { status: "unavailable" | "failed"; error: ToolError }
);
