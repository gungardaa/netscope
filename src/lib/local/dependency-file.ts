type PackageEntry = { name: string; version: string };

export function directNpmPackages(text: string): PackageEntry[] {
  if (!text.length || text.length > 2 * 1024 * 1024)
    throw new Error("Choose a package-lock.json file of up to 2 MiB.");
  function record(input: unknown): Record<string, unknown> {
    return typeof input === "object" && input !== null && !Array.isArray(input)
      ? (input as Record<string, unknown>)
      : {};
  }
  let parsed;
  try {
    parsed = record(JSON.parse(text));
  } catch {
    throw new Error("The package lockfile is not valid JSON.");
  }
  if (parsed.lockfileVersion !== 2 && parsed.lockfileVersion !== 3)
    throw new Error(
      "Choose an npm package-lock.json using lockfile version 2 or 3.",
    );
  const packages = record(parsed.packages);
  const root = record(packages[""]);
  const names = new Set(
    ["dependencies", "devDependencies", "optionalDependencies"].flatMap(
      (field) => Object.keys(record(root[field])),
    ),
  );
  const resolved: PackageEntry[] = [];
  for (const name of names) {
    if (!/^(@[a-z\d][a-z\d._-]*\/)?[a-z\d][a-z\d._-]*$/i.test(name)) continue;
    const entry = record(packages["node_modules/" + name]);
    const version = entry.version;
    if (
      entry.link ||
      (typeof entry.name === "string" && entry.name !== name) ||
      typeof version !== "string" ||
      version.length > 128 ||
      !/^\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/.test(version) ||
      (typeof entry.resolved === "string" &&
        !/^https?:\/\//i.test(entry.resolved))
    )
      continue;
    resolved.push({ name, version });
  }
  if (!resolved.length)
    throw new Error(
      "The lockfile contains no supported direct packages with exact versions.",
    );
  if (resolved.length > 500)
    throw new Error(
      "Use a lockfile with at most 500 supported direct packages.",
    );
  return resolved.sort((a, b) => a.name.localeCompare(b.name));
}
