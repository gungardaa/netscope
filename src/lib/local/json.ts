export function formatJson(text: string, minify = false) {
  try {
    JSON.parse(text);
  } catch (error) {
    const message = error instanceof SyntaxError ? error.message : "";
    const location = /position (\d+)/i.exec(message);
    if (location) {
      const lines = text.slice(0, Number(location[1])).split(/\r\n?|\n/);
      throw new Error(
        "Invalid JSON at line " +
          lines.length +
          ", column " +
          ((lines.at(-1)?.length ?? 0) + 1) +
          ".",
      );
    }
    if (/end of|eof/i.test(message))
      throw new Error(
        "Invalid JSON. The input ends before the value is complete.",
      );
    throw new Error(
      "Invalid JSON. Check the value, punctuation, and quoted keys.",
    );
  }

  // Keep number tokens, escape sequences, and repeated keys exactly as entered.
  const tokens = text.match(
    /"(?:[^"\\]|\\[\s\S])*"|[{}\[\],:]|[^\s{}\[\],:"]+/g,
  )!;
  if (minify) return tokens.join("");
  let depth = 0;
  let output = "";
  for (const [index, token] of tokens.entries()) {
    const previous = tokens[index - 1];
    const next = tokens[index + 1];
    if (token === "}" || token === "]") {
      depth--;
      if (previous !== "{" && previous !== "[")
        output += "\n" + "  ".repeat(depth);
    }
    output += token;
    if (token === "{" || token === "[") {
      depth++;
      if (depth > 128)
        throw new Error("Pretty printing supports up to 128 nesting levels.");
      if (next !== "}" && next !== "]") output += "\n" + "  ".repeat(depth);
    }
    if (token === ",") output += "\n" + "  ".repeat(depth);
    if (token === ":") output += " ";
    if (output.length > 1_000_000)
      throw new Error(
        "The formatted JSON exceeds 1,000,000 characters. Try Minify.",
      );
  }
  return output;
}
