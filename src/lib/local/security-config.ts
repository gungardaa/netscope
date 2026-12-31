import {
  isAlias,
  isMap,
  isNode,
  isPair,
  isSeq,
  LineCounter,
  parseAllDocuments,
  visit,
  type Document,
} from "yaml";
import type { Finding } from "./security-headers";

type Node = Record<string, unknown>;
type Path = (string | number)[];
type ConfigKind = "compose" | "kubernetes" | "iam";
const node = (value: unknown): Node =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Node)
    : {};
const entries = (value: unknown): unknown[] =>
  Array.isArray(value) ? value : value === undefined ? [] : [value];

export function reviewConfig(input: string, kind: ConfigKind): Finding[] {
  if (!input.trim() || input.length > 100000)
    throw new Error("Paste configuration of up to 100,000 characters.");
  let docs: Document[];
  const lines = new LineCounter();
  try {
    docs = parseAllDocuments(input, {
      lineCounter: lines,
      schema: "core",
      strict: true,
      uniqueKeys: true,
    });
    if (
      docs.length > 12 ||
      docs.some((doc) => doc.errors.length || doc.warnings.length)
    )
      throw new Error("Invalid documents");
    for (const doc of docs) {
      let visited = 0;
      visit(doc, (_key, item, path) => {
        if (
          ++visited > 12000 ||
          path.length > 28 ||
          isAlias(item) ||
          (isNode(item) && item.tag) ||
          (isPair(item) && (!item.key || isMap(item.key) || isSeq(item.key)))
        )
          throw new Error("Unsupported configuration");
      });
    }
  } catch {
    throw new Error(
      "Use valid JSON or YAML with simple keys, no tags or aliases, and up to 12 documents.",
    );
  }

  const results: Finding[] = [];
  const limit =
    "This rule reviews this document only. Effective access depends on the deployment and its other policies.";
  let supported = 0;
  for (const [index, doc] of docs.entries()) {
    const root = node(doc.toJS({ maxAliasCount: 0 }));
    function warn(path: Path, rule: string, value: string, action: string) {
      if (results.length >= 120) return;
      const ast = doc.getIn(path, true) as
        { range?: [number, number, number] } | undefined;
      const line = ast?.range ? lines.linePos(ast.range[0]).line : null;
      results.push({
        rule,
        status: "Warning",
        evidence:
          "In document " +
          (index + 1) +
          (line ? ", line " + line : "") +
          ", " +
          value,
        action,
        limit,
      });
    }
    if (kind === "compose" && Object.keys(node(root.services)).length) {
      supported++;
      for (const [name, value] of Object.entries(node(root.services))) {
        const service = node(value);
        const base = ["services", name];
        if (service.privileged === true)
          warn(
            [...base, "privileged"],
            "Container privileges",
            "privileged is true.",
            "Remove privileged mode and add only required permissions.",
          );
        for (const field of ["network_mode", "pid", "ipc"]) {
          if (service[field] === "host")
            warn(
              [...base, field],
              "Host namespace sharing",
              field + " is set to host.",
              "Use the default isolated namespace when possible.",
            );
        }
        entries(service.volumes).forEach((value, offset) => {
          const mount = node(value);
          if (
            mount.type === "bind" ||
            (typeof value === "string" && /^(?:[./~]|[a-z]:[\\/])/i.test(value))
          ) {
            warn(
              [...base, "volumes", offset],
              "Host bind mount",
              "A host filesystem path is mounted.",
              "Check scope and use read-only access where possible.",
            );
          }
        });
      }
    } else if (kind === "kubernetes") {
      const paths: Record<string, Path> = {
        Pod: ["spec"],
        Deployment: ["spec", "template", "spec"],
        StatefulSet: ["spec", "template", "spec"],
        DaemonSet: ["spec", "template", "spec"],
        ReplicaSet: ["spec", "template", "spec"],
        Job: ["spec", "template", "spec"],
        CronJob: ["spec", "jobTemplate", "spec", "template", "spec"],
      };
      const base = Object.hasOwn(paths, String(root.kind))
        ? paths[String(root.kind)]
        : null;
      if (!base) continue;
      const pod = node(
        base.reduce<unknown>((value, part) => node(value)[part], root),
      );
      if (!Object.keys(pod).length) continue;
      supported++;
      for (const field of ["hostNetwork", "hostPID", "hostIPC"]) {
        if (pod[field] === true)
          warn(
            [...base, field],
            "Host namespace sharing",
            field + " is true.",
            "Keep pod namespaces isolated unless the workload explicitly requires host access.",
          );
      }
      entries(pod.volumes).forEach((value, offset) => {
        if (Object.hasOwn(node(value), "hostPath"))
          warn(
            [...base, "volumes", offset, "hostPath"],
            "HostPath volume",
            "A volume references the node’s filesystem.",
            "Prefer a managed volume or narrow the authorized host path.",
          );
      });
      for (const field of [
        "containers",
        "initContainers",
        "ephemeralContainers",
      ]) {
        entries(pod[field]).forEach((value, offset) => {
          const context = node(node(value).securityContext);
          if (context.privileged === true)
            warn(
              [...base, field, offset, "securityContext", "privileged"],
              "Container privileges",
              "privileged is true.",
              "Disable privileged mode and use narrowly scoped capabilities.",
            );
          if (context.allowPrivilegeEscalation === true)
            warn(
              [
                ...base,
                field,
                offset,
                "securityContext",
                "allowPrivilegeEscalation",
              ],
              "Privilege escalation",
              "allowPrivilegeEscalation is true.",
              "Set allowPrivilegeEscalation to false where supported.",
            );
        });
      }
    } else if (kind === "iam" && root.Statement) {
      entries(root.Statement).forEach((item, offset) => {
        const statement = node(item);
        if (statement.Effect !== "Allow" && statement.Effect !== "Deny") return;
        supported++;
        if (statement.Effect !== "Allow") return;
        const base = Array.isArray(root.Statement)
          ? ["Statement", offset]
          : ["Statement"];
        for (const field of ["Action", "Resource"]) {
          if (
            entries(statement[field]).some(
              (value) => typeof value === "string" && /[*?]/.test(value),
            )
          )
            warn(
              [...base, field],
              "Wildcard IAM " + field.toLowerCase(),
              "An Allow statement includes a wildcard.",
              "Use narrower actions and resources where the service supports them, and review applicable conditions.",
            );
        }
        const principal = statement.Principal;
        if (
          principal === "*" ||
          Object.values(node(principal)).some((value) =>
            entries(value).includes("*"),
          )
        )
          warn(
            [...base, "Principal"],
            "Wildcard IAM principal",
            "An Allow statement includes a wildcard principal.",
            "Scope the principal and review any effective conditions.",
          );
        if (statement.NotAction || statement.NotResource)
          warn(
            base,
            "Inverted IAM Allow scope",
            "An Allow statement uses NotAction or NotResource.",
            "Review the effective scope and prefer explicit allowlists when practical.",
          );
      });
    }
  }
  if (!supported)
    throw new Error(
      "No supported document was found for the selected configuration type.",
    );
  return results.length
    ? results
    : [
        {
          rule: "Supported configuration checks",
          status: "Observed",
          evidence: "No rule matched the supported fields.",
          action: "Review the full deployment policy separately.",
          limit,
        },
      ];
}
