"use client";
import { useState } from "react";
import { ToolForm, TextField, ResultPanel } from "@/components/tool-controls";
export default function FixtureWorkspace() {
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const [length, setLength] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  return (
    <>
      <ToolForm
        busy={busy}
        method="Runs in your browser"
        onSubmit={async (event) => {
          if (!text) {
            setError("Enter some text.");
            event.currentTarget.querySelector("input")?.focus();
            return;
          }
          setBusy(true);
          setLength(null);
          await new Promise((resolve) => setTimeout(resolve, 250));
          setLength(text.length);
          setBusy(false);
        }}
      >
        <TextField
          label="Text"
          value={text}
          onChange={(s) => {
            setText(s);
            setError("");
            setLength(null);
          }}
          error={error}
        />
      </ToolForm>
      {length !== null && (
        <ResultPanel
          result={{ status: "success", method: "local", data: length }}
          exportData={{ length }}
        >
          {length} characters
        </ResultPanel>
      )}
    </>
  );
}
