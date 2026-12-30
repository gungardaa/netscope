import { diffLines } from "diff";

export function compareLines(original: string, modified: string) {
  const parts = diffLines(original, modified, {
    timeout: 700,
    maxEditLength: 4000,
  });
  if (!parts)
    throw new Error(
      "The comparison exceeded its work limit. Compare smaller sections.",
    );
  let added = 0,
    removed = 0,
    unchanged = 0;
  const lines = parts.map((part) => {
    if (part.added) added += part.count;
    else if (part.removed) removed += part.count;
    else unchanged += part.count;
    const marker = part.added ? "+" : part.removed ? "-" : " ";
    const terminated = part.value.endsWith("\n");
    const content = terminated ? part.value.slice(0, -1) : part.value;
    return (
      content
        .split("\n")
        .map((line) => marker + " " + line)
        .join("\n") + (terminated ? "" : "\n\\ No newline at end of text")
    );
  });
  return { added, removed, unchanged, text: lines.join("\n") };
}
