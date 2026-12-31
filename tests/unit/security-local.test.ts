import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import {
  inspectCookies,
  inspectHeaders,
  inspectIndicators,
  parseHeaders,
} from "@/lib/local/security-headers";
import { inspectUrl } from "@/lib/local/security-url";
import { reviewConfig } from "@/lib/local/security-config";
import { readCertificate } from "@/lib/local/certificates";
import { directNpmPackages } from "@/lib/local/dependency-file";
import { parseSecurityContact } from "@/lib/network/security-contact";

describe("local defensive checks", () => {
  it("separates evidence and uncertainty in a response", () => {
    const findings = inspectHeaders(
      [
        "HTTP/2 200",
        "Strict-Transport-Security: max-age=0",
        "Content-Security-Policy-Report-Only: script-src 'nonce-private'",
        "X-Frame-Options: SAMEORIGIN",
        "X-Content-Type-Options: typo",
        "Referrer-Policy: no-referrer",
      ].join("\r\n"),
    );
    expect(findings.map(({ status }) => status)).toEqual([
      "Warning",
      "Missing",
      "Observed",
      "Uncertain",
      "Observed",
      "Missing",
    ]);
    expect(
      findings.every(
        ({ evidence, action, limit }) => evidence && action && limit,
      ),
    ).toBe(true);
    expect(JSON.stringify(findings)).not.toContain("nonce-private");
    expect(() => parseHeaders("X-Test: value\n folded")).toThrow();
    expect(() => parseHeaders("X-Test: " + "x".repeat(65536))).toThrow();
  });

  it("honors per-line cookies and never exports the names or values", () => {
    const cookies = inspectCookies(
      [
        "Set-Cookie: __Host-secretid=private-value; Secure; HttpOnly; Path=/; SameSite=Lax; Expires=Thu, 03 Jan 2030 00:00:00 GMT",
        "Set-Cookie: __Secure-session=second-private; SameSite=None; Domain=example.com",
        "Set-Cookie: example=test; SameSite=invalid; SameSite=Lax",
      ].join("\n"),
    );
    expect(cookies.map(({ status }) => status)).toEqual([
      "Observed",
      "Warning",
      "Uncertain",
    ]);
    expect(JSON.stringify(cookies)).not.toMatch(
      /secretid|private|example\.com/,
    );
    expect(cookies[1].evidence).toContain("prefix requirements");
  });

  it("recognizes known clues and returns offline, defanged URL evidence", () => {
    expect(
      inspectIndicators("CF-Ray: secret-edge-token", "cdn")[0],
    ).toMatchObject({
      status: "Observed",
      rule: "Cloudflare header indicator",
    });
    expect(
      inspectIndicators("x-powered-by: Express 4.0", "technology")[0].rule,
    ).toBe("Express header indicator");
    const url = inspectUrl(
      "Review https://name:pass@bücher.example/token?key=secret",
    );
    expect(url.facts).toContainEqual([
      "ASCII hostname",
      "xn--bcher-kva[.]example",
    ]);
    expect(url.facts).toContainEqual(["Unicode hostname", "bücher[.]example"]);
    expect(url.findings.map(({ rule }) => rule)).toContain(
      "Embedded account details",
    );
    expect(JSON.stringify(url)).not.toMatch(/pass|key=secret|\/token/);
    expect(() => inspectUrl("invalid")).toThrow();
  });

  it("reports bounded configuration findings at source locations", () => {
    const compose = reviewConfig(
      "services:\n  app:\n    privileged: true\n    environment:\n      SECRET: private-document\n    network_mode: host\n",
      "compose",
    );
    expect(compose.map(({ evidence }) => evidence)).toEqual([
      "In document 1, line 3, privileged is true.",
      "In document 1, line 6, network_mode is set to host.",
    ]);
    expect(JSON.stringify(compose)).not.toContain("private-document");
    expect(
      reviewConfig(
        "kind: Pod\nspec:\n  volumes:\n    - hostPath: {path: /private}\n  containers:\n    - securityContext: {allowPrivilegeEscalation: true}\n",
        "kubernetes",
      ),
    ).toHaveLength(2);
    expect(
      reviewConfig(
        '{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}',
        "iam",
      ),
    ).toHaveLength(2);
    expect(() =>
      reviewConfig("services: &svc {}\nservices2: *svc", "compose"),
    ).toThrow();
    expect(() =>
      reviewConfig("services:\n  app: !unknown privileged", "compose"),
    ).toThrow();
    expect(() =>
      reviewConfig("kind: Service\nspec: {}", "kubernetes"),
    ).toThrow();
  });

  it("reads an actual certificate fixture and compares dates on both sides", async () => {
    const pem = await readFile(
      "tests/fixtures/security-certificate.pem",
      "utf8",
    );
    const result = await readCertificate(pem, 0);
    expect(result.status).toBe("Not yet valid");
    expect(result.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(
      (await readCertificate(pem, Date.parse(result.notAfter) + 1)).status,
    ).toBe("Expired");
    expect(
      (await readCertificate(pem, Date.parse(result.notBefore))).status,
    ).toBe("Within validity period");
    await expect(
      readCertificate(
        "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
      ),
    ).rejects.toThrow();
  });

  it("selects only direct supported npm coordinates", () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { dependencies: { example: "^1.0.0", symlink: "*" } },
        "node_modules/example": {
          version: "1.2.3",
          resolved: "https://registry.npmjs.org/example/-/example-1.2.3.tgz",
        },
        "node_modules/symlink": { link: true },
        "node_modules/nested": { version: "2.0.0" },
      },
    });
    expect(directNpmPackages(lock)).toEqual([
      { name: "example", version: "1.2.3" },
    ]);
    expect(() => directNpmPackages('{"lockfileVersion":1}')).toThrow();
  });

  it("checks expiry and avoids exposing URL credentials or query strings", () => {
    const output = parseSecurityContact(
      "Contact: mailto:security@example.com?subject=private\nContact: https://person:secret@example.com/report\nExpires: 2026-01-02T00:00:00Z\nPolicy: https://example.com/policy?access=private\nCanonical: https://example.com/.well-known/security.txt\n",
      "https://example.com/.well-known/security.txt",
      Date.UTC(2026, 0, 3),
    );
    expect(output.findings?.map(({ status }) => status)).toEqual([
      "Observed",
      "Warning",
      "Observed",
    ]);
    expect(JSON.stringify(output)).not.toMatch(/private|secret/);
    expect(
      parseSecurityContact(
        "Contact: ignored\nExpires: 2026-01-02T00:00:00Z\nExpires: 2026-01-03T00:00:00Z",
        "https://example.com",
      ).findings?.map(({ status }) => status),
    ).toEqual(["Uncertain", "Uncertain", "Missing"]);
  });
});
