import { compareLines } from "./text-diff";
self.onmessage = ({
  data,
}: MessageEvent<{ original: string; modified: string }>) => {
  try {
    self.postMessage({ result: compareLines(data.original, data.modified) });
  } catch (reason) {
    self.postMessage({
      error:
        reason instanceof Error ? reason.message : "The comparison failed.",
    });
  }
};
