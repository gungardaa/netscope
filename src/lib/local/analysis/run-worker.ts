import type { LocalOutput } from "@/components/local-workspace";
import type { AnalysisJob, CaptureFilters } from "./jobs";
import type { CaptureOutput } from "./capture";

export function runAnalysisWorker(
  job: AnalysisJob,
  signal: AbortSignal,
): Promise<LocalOutput | CaptureOutput> {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./analysis.worker.ts", import.meta.url));
    function cleanup() {
      window.clearTimeout(timeout);
      signal.removeEventListener("abort", cancel);
      worker.terminate();
    }
    function cancel() {
      cleanup();
      reject(signal.reason);
    }
    const timeout = window.setTimeout(
      () => {
        cleanup();
        reject(
          new Error(
            job.kind === "regex"
              ? "The regex test timed out. Try a simpler pattern or shorter text."
              : "The analysis timed out. Try a smaller input.",
          ),
        );
      },
      job.kind === "regex" ? 3500 : 12000,
    );
    signal.addEventListener("abort", cancel, { once: true });
    worker.onmessage = ({
      data,
    }: MessageEvent<
      { output: LocalOutput | CaptureOutput } | { error: string }
    >) => {
      cleanup();
      if ("output" in data) resolve(data.output);
      else reject(new Error(data.error));
    };
    worker.onerror = worker.onmessageerror = () => {
      cleanup();
      reject(
        new Error("The analysis worker could not load or return a result."),
      );
    };
    try {
      worker.postMessage(job, "file" in job && job.file ? [job.file] : []);
    } catch {
      cleanup();
      reject(
        new Error("The browser could not send the input to the local worker."),
      );
    }
  });
}

export async function runCapture(
  file: File | undefined,
  signal: AbortSignal,
  filters?: CaptureFilters,
): Promise<CaptureOutput> {
  signal.throwIfAborted();
  const job: AnalysisJob = file
    ? { kind: "capture", file: await file.arrayBuffer(), filters }
    : { kind: "capture", sample: true, filters };
  const output = await runAnalysisWorker(job, signal);
  if (!("capture" in output)) {
    throw new Error("The analysis worker did not return a capture summary.");
  }
  return output;
}
