import type { LocalOutput } from "@/components/local-workspace";
import type { AnalysisJob } from "./jobs";
import type { CaptureOutput } from "./capture";

function utf8Text(file: ArrayBuffer | undefined, text: string, label: string) {
  if (!file) return text;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(file);
  } catch {
    throw new Error("Choose a " + label + " file encoded as UTF-8.");
  }
}

async function analyze(job: AnalysisJob): Promise<LocalOutput | CaptureOutput> {
  switch (job.kind) {
    case "capture": {
      const { inspectCapture } = await import("./capture");
      if ("sample" in job) {
        const { sampleCapture } = await import("./samples");
        return inspectCapture(sampleCapture(), true, job.filters);
      }
      return inspectCapture(new Uint8Array(job.file), false, job.filters);
    }
    case "frame": {
      const [{ inspectFrame }, { loadBytes }] = await Promise.all([
        import("./packet"),
        import("./bytes"),
      ]);
      return inspectFrame(loadBytes(job, true), job.link);
    }
    case "hex": {
      const { loadBytes, inspectHex } = await import("./bytes");
      return inspectHex(loadBytes(job, true), job.offset);
    }
    case "entropy": {
      const { loadBytes, inspectEntropy } = await import("./bytes");
      return inspectEntropy(loadBytes(job), job.blockSize);
    }
    case "certificate": {
      const { readCertificate } = await import("../certificates");
      const input =
        job.file && new Uint8Array(job.file)[0] === 0x30
          ? job.file
          : utf8Text(job.file, job.text, "PEM");
      const result = await readCertificate(input, Date.now(), true);
      return {
        facts: [
          ["Subject", result.subject.slice(0, 1024) || "Empty"],
          ["Issuer", result.issuer.slice(0, 1024) || "Empty"],
          ["Serial number", result.serial],
          ["Validity", result.status],
          ["Not before (UTC)", result.notBefore],
          ["Not after (UTC)", result.notAfter],
          ["Signature algorithm", result.signature],
          ["Public key algorithm", result.publicKey],
          ["SHA-256 fingerprint", result.fingerprint],
        ],
        tables: [
          {
            title: "Subject alternative names",
            headers: ["Type", "Value"],
            rows: result.names,
          },
          {
            title: "Certificate extensions",
            headers: ["OID", "Critical", "Details"],
            rows: result.extensions,
          },
        ],
        warnings: [
          "This decodes one certificate. Trust, revocation, signatures, and hostname verification require separate checks.",
          ...result.warnings,
        ],
        freshness: "imported",
      };
    }
    case "file": {
      const { inspectFile } = await import("./bytes");
      return inspectFile(job.file);
    }
    case "strings": {
      const [{ extractStrings }, { loadBytes }] = await Promise.all([
        import("./text"),
        import("./bytes"),
      ]);
      return extractStrings(loadBytes(job), job.minimum);
    }
    case "log": {
      const { inspectLog } = await import("./log");
      return inspectLog(
        utf8Text(job.file, job.text, "log"),
        job.level,
        job.filter,
      );
    }
    case "regex": {
      const { testRegex } = await import("./text");
      return testRegex(job.pattern, job.flags, job.text);
    }
    case "pipeline": {
      const { runPipeline } = await import("./text");
      return runPipeline(job.text, job.steps);
    }
    case "har": {
      const { inspectHar } = await import("./har");
      if ("sample" in job) {
        const { sampleHar } = await import("./samples");
        return {
          ...inspectHar(sampleHar),
          source: { name: "Built-in synthetic HAR" },
        };
      }
      return inspectHar(utf8Text(job.file, "", "HAR"));
    }
  }
}

self.onmessage = async ({ data }: MessageEvent<AnalysisJob>) => {
  try {
    self.postMessage({ output: await analyze(data) });
  } catch (error) {
    self.postMessage({
      error:
        error instanceof Error && !(error instanceof RangeError)
          ? error.message
          : "The browser could not process this input within the available limits.",
    });
  }
};
