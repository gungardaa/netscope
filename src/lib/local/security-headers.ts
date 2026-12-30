export type Finding = {
  rule: string;
  status: "Observed" | "Missing" | "Warning" | "Uncertain";
  evidence: string;
  action: string;
  limit: string;
};

export function parseHeaders(input: string) {
  if (!input.trim() || input.length > 65536 || /\r(?!\n)/.test(input))
    throw new Error(
      "Paste a response header block of up to 65,536 characters.",
    );
  const headers = new Map<string, string[]>();
  const lines = input.trim().split(/\r?\n/);
  if (lines.length > 250) throw new Error("Use at most 250 header lines.");
  if (/^HTTP\/[1-3](?:\.\d)? [1-5]\d{2}(?: .*)?$/i.test(lines[0]))
    lines.shift();
  for (const line of lines) {
    const match =
      /^([!#$%&'*+.^_`|~0-9a-z-]+):[ \t]*([^\x00-\x08\x0a-\x1f\x7f]*)$/i.exec(
        line,
      );
    if (!match) throw new Error("Use one complete Name: value field per line.");
    const name = match[1].toLowerCase();
    const values = headers.get(name) ?? [];
    values.push(match[2].trim());
    headers.set(name, values);
  }
  return headers;
}

const responseLimit =
  "Evidence comes from the pasted response only. Policies can vary across routes and browsers.";
export const headerCheckRules = [
  "HSTS requires a positive max-age",
  "CSP enforcement and script sources",
  "Frame embedding restrictions",
  "MIME sniffing guard",
  "Referrer disclosure policy",
  "Permissions Policy declaration",
] as const;
const policyKeys = (value: string) =>
  value
    .split(";")
    .map((directive) => directive.trim().split(/\s+/).filter(Boolean));

export function inspectHeaders(input: string): Finding[] {
  const headers = parseHeaders(input);
  const get = (name: string) => headers.get(name) ?? [];
  const hsts = get("strict-transport-security");
  const maxAge = policyKeys(hsts[0] ?? "")
    .map((parts) => parts.join(" "))
    .filter((part) => /^max-age\b/i.test(part));
  const seconds = /^max-age\s*=\s*(\d+)$/i.exec(maxAge[0] ?? "")?.[1];
  const hstsValid =
    hsts.length === 1 && maxAge.length === 1 && seconds !== undefined;
  const expiredHsts = seconds !== undefined && /^0+$/.test(seconds);
  const csp = get("content-security-policy").flatMap((value) =>
    value.split(",").map(policyKeys),
  );
  const activeCsp = csp.some((directives) =>
    directives.some(
      ([name, ...values]) =>
        (values.length &&
          /^(?:default-src|script-src(?:-elem|-attr)?|style-src(?:-elem|-attr)?|img-src|font-src|connect-src|object-src|frame-src|child-src|worker-src|media-src|manifest-src|frame-ancestors|base-uri|form-action)$/i.test(
            name ?? "",
          )) ||
        /^(?:sandbox|upgrade-insecure-requests)$/i.test(name ?? ""),
    ),
  );
  const broad = csp.some((rules) =>
    rules.some(
      ([name, ...sources]) =>
        /^(default-src|script-src|script-src-elem)$/i.test(name ?? "") &&
        sources.some((source) =>
          /^(?:\*|https?:|'unsafe-inline'|'unsafe-eval')$/i.test(source),
        ),
    ),
  );
  const frames = csp.some((rules) =>
    rules.some(
      ([name, ...sources]) =>
        name?.toLowerCase() === "frame-ancestors" &&
        sources.length &&
        sources.every((source) =>
          /^(?:'none'|'self'|(?:https?:\/\/)?(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*(?::\d{1,5})?)$/i.test(
            source,
          ),
        ),
    ),
  );
  const frameOptions = get("x-frame-options");
  const validFrame =
    frameOptions.length === 1 && /^(deny|sameorigin)$/i.test(frameOptions[0]);
  const mime = get("x-content-type-options");
  const referrer = get("referrer-policy");
  const policies =
    "no-referrer no-referrer-when-downgrade same-origin origin strict-origin origin-when-cross-origin strict-origin-when-cross-origin unsafe-url".split(
      " ",
    );
  const lastPolicy = referrer
    .flatMap((value) =>
      value
        .toLowerCase()
        .split(",")
        .map((item) => item.trim()),
    )
    .filter((item) => policies.includes(item))
    .at(-1);
  const permissions = get("permissions-policy");
  function field(
    rule: string,
    status: Finding["status"],
    evidence: string,
    action: string,
  ): Finding {
    return { rule, status, evidence, action, limit: responseLimit };
  }
  return [
    field(
      headerCheckRules[0],
      !hsts.length
        ? "Missing"
        : !hstsValid
          ? "Uncertain"
          : expiredHsts
            ? "Warning"
            : "Observed",
      !hsts.length
        ? "Header absent."
        : !hstsValid
          ? "Expected one header and one numeric max-age."
          : !expiredHsts
            ? "A positive max-age was supplied."
            : "max-age=0 removes the policy.",
      "Serve a single suitable HSTS policy on HTTPS after confirming HTTPS coverage.",
    ),
    field(
      headerCheckRules[1],
      activeCsp
        ? broad
          ? "Warning"
          : "Observed"
        : csp.length
          ? "Uncertain"
          : "Missing",
      activeCsp
        ? broad
          ? "A policy lists a wildcard, a scheme-wide source, or an unsafe script keyword."
          : "The header contains a recognizable enforcement directive."
        : get("content-security-policy-report-only").length
          ? "Report-only header supplied. It provides monitoring."
          : csp.length
            ? "No recognizable policy directive was found."
            : "Header absent.",
      "Review effective directives and narrow script sources to the application’s requirements.",
    ),
    field(
      headerCheckRules[2],
      frames || validFrame
        ? "Observed"
        : frameOptions.length ||
            csp.some((rules) =>
              rules.some(([name]) => name?.toLowerCase() === "frame-ancestors"),
            )
          ? "Uncertain"
          : "Missing",
      frames
        ? "An enforcing policy declares frame-ancestors."
        : validFrame
          ? "X-Frame-Options declares DENY or SAMEORIGIN."
          : "No supported frame restriction was established.",
      "Use frame-ancestors with the intended embedding origins.",
    ),
    field(
      headerCheckRules[3],
      !mime.length
        ? "Missing"
        : mime.length === 1 && /^nosniff$/i.test(mime[0])
          ? "Observed"
          : "Uncertain",
      !mime.length
        ? "Header absent."
        : mime.length === 1 && /^nosniff$/i.test(mime[0])
          ? "nosniff was supplied."
          : "Expected one nosniff value.",
      "Send nosniff alongside correct response Content-Type values.",
    ),
    field(
      headerCheckRules[4],
      !referrer.length
        ? "Missing"
        : !lastPolicy
          ? "Uncertain"
          : lastPolicy === "unsafe-url"
            ? "Warning"
            : "Observed",
      lastPolicy ??
        (referrer.length ? "No recognized fallback value." : "Header absent."),
      "Choose a policy that limits cross-origin URL disclosure.",
    ),
    field(
      headerCheckRules[5],
      !permissions.length
        ? "Missing"
        : permissions.some((value) =>
              /(?:^|,)\s*[a-z][a-z-]*\s*=\s*(?:\([^)]*\)|\*|self)(?:\s*,|\s*$)/i.test(
                value,
              ),
            )
          ? "Observed"
          : "Uncertain",
      permissions.length
        ? "The header was supplied. Browser feature support and directive validity can vary."
        : "Header absent.",
      "Declare intended browser feature permissions and verify them in supported browsers.",
    ),
  ];
}

export function inspectCookies(input: string): Finding[] {
  const headers = parseHeaders(input);
  const cookies = headers.get("set-cookie") ?? [];
  if (!cookies.length)
    throw new Error("Include at least one Set-Cookie header.");
  return cookies.map((cookie, index) => {
    const [pair, ...tokens] = cookie.split(";");
    const name = pair.slice(0, pair.indexOf("="));
    const attrs = new Map<string, string>();
    let duplicate = false;
    for (const token of tokens) {
      const [rawKey, ...value] = token.split("=");
      const key = rawKey.trim().toLowerCase();
      if (attrs.has(key)) duplicate = true;
      attrs.set(key, value.join("=").trim());
    }
    const secure = attrs.has("secure");
    const httpOnly = attrs.has("httponly");
    const sameSite = attrs.get("samesite")?.toLowerCase() ?? "";
    const recognized = ["strict", "lax", "none"].includes(sameSite);
    const domain = attrs.has("domain");
    const path = attrs.get("path");
    const invalid =
      pair.indexOf("=") < 1 ||
      /[^\w!#$%&'*+.^|~-]/.test(name) ||
      duplicate ||
      (attrs.has("samesite") && !recognized) ||
      (domain && !attrs.get("domain")) ||
      (path !== undefined && !path.startsWith("/")) ||
      /,(?!\s*\d{1,2}\s)/.test(pair.slice(pair.indexOf("=") + 1));
    const prefixMismatch =
      (/^__(?:Host|Secure)-/i.test(name) && !secure) ||
      (/^__Host-/i.test(name) && (domain || path !== "/"));
    return {
      rule: "Cookie " + (index + 1) + " security attributes",
      status: invalid
        ? "Uncertain"
        : !secure || !httpOnly || !recognized || prefixMismatch
          ? "Warning"
          : "Observed",
      evidence: [
        "Secure " + (secure ? "present" : "absent"),
        "HttpOnly " + (httpOnly ? "present" : "absent"),
        "SameSite " +
          (recognized
            ? sameSite
            : attrs.has("samesite")
              ? "unrecognized"
              : "absent"),
        domain ? "Domain attribute present" : "Host-only by default",
        path === "/" ? "Root path" : path ? "Explicit path" : "Default path",
        ...(prefixMismatch ? ["Cookie prefix requirements are unmet"] : []),
        ...(invalid ? ["Malformed or repeated data needs review"] : []),
      ].join(" · "),
      action:
        "For sensitive cookies, review Secure, HttpOnly, an explicit SameSite mode, and intended host and path scope.",
      limit:
        "Cookie names and values are withheld. Browser behavior depends on origin, context, and cookie purpose.",
    };
  });
}

const cdnClues = [
  ["cf-ray", /./, "Cloudflare"],
  ["x-amz-cf-id", /./, "Amazon CloudFront"],
  ["x-vercel-id", /./, "Vercel"],
  ["x-served-by", /\bcache-/i, "Fastly-style cache"],
  ["x-akamai-transformed", /./, "Akamai"],
  ["x-sucuri-id", /./, "Sucuri"],
] as const;
const technologyClues = [
  ["server", /\bnginx\b/i, "nginx"],
  ["server", /\bapache\b/i, "Apache"],
  ["server", /\bMicrosoft-IIS\b/i, "Microsoft IIS"],
  ["server", /\bcaddy\b/i, "Caddy"],
  ["x-powered-by", /\bNext\.js\b/i, "Next.js"],
  ["x-powered-by", /\bExpress\b/i, "Express"],
  ["x-powered-by", /\bPHP\b/i, "PHP"],
  ["x-powered-by", /\bASP\.NET\b/i, "ASP.NET"],
  ["x-nextjs-cache", /./, "Next.js cache"],
] as const;

export function inspectIndicators(
  input: string,
  kind: "cdn" | "technology",
): Finding[] {
  const headers = parseHeaders(input);
  const clues = kind === "cdn" ? cdnClues : technologyClues;
  const result = clues.flatMap(([header, pattern, label]): Finding[] =>
    headers.get(header)?.some((value) => pattern.test(value))
      ? [
          {
            rule: label + " header indicator",
            status: "Observed",
            evidence: "A recognized pattern appears in " + header + ".",
            action:
              "Confirm the product against your own configuration or inventory.",
            limit:
              "Intermediaries and applications can add, remove, or spoof this clue.",
          },
        ]
      : [],
  );
  return result.length
    ? result
    : [
        {
          rule: "Known response header patterns",
          status: "Missing",
          evidence: "No pattern from this tool’s header list matched.",
          action: "Check the service configuration for product information.",
          limit: "The list covers a subset of products and deployments.",
        },
      ];
}
