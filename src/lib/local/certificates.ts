import { hashBytes } from "./crypto-tools";

export async function readCertificate(
  input: string | ArrayBuffer,
  now = Date.now(),
  details = false,
) {
  const size = typeof input === "string" ? input.length : input.byteLength;
  if (
    !size ||
    size > 65536 ||
    (typeof input === "string" &&
      !/^\s*-----BEGIN CERTIFICATE-----\s+[a-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*$/i.test(
        input,
      ))
  )
    throw new Error(
      "Supply one " +
        (details ? "PEM or DER" : "PEM") +
        " certificate of up to 64 KiB. Private keys and bundles are unsupported.",
    );
  await import("reflect-metadata");
  const {
    X509Certificate,
    BasicConstraintsExtension,
    ExtendedKeyUsageExtension,
    KeyUsagesExtension,
    KeyUsageFlags,
    SubjectAlternativeNameExtension,
  } = await import("@peculiar/x509");
  try {
    const certificate = new X509Certificate(
      typeof input === "string" ? input.trim() : input,
      {
        berOptions: {
          maxDepth: 32,
          maxNodes: 4096,
          maxContentLength: 65536,
          requireFullInput: true,
        },
      },
    );
    const starts = certificate.notBefore.getTime();
    const ends = certificate.notAfter.getTime();
    if (!Number.isFinite(starts) || !Number.isFinite(ends) || ends < starts)
      throw new Error("Invalid validity dates");
    const extensions: string[][] = [];
    const names: string[][] = [];
    const warnings: string[] = [];
    if (details) {
      const entries = certificate.extensions;
      for (const extension of entries.slice(0, 64)) {
        let description: string;
        if (extension instanceof BasicConstraintsExtension) {
          description =
            "Basic constraints (CA " +
            (extension.ca ? "yes" : "no") +
            (extension.pathLength === undefined
              ? ""
              : ", path length " + extension.pathLength) +
            ")";
        } else if (extension instanceof KeyUsagesExtension) {
          const flags = Object.values(KeyUsageFlags).flatMap((flag) =>
            typeof flag === "number" && (extension.usages & flag) !== 0
              ? [KeyUsageFlags[flag]]
              : [],
          );
          description =
            "Key usage (" + (flags.join(", ") || "no recognized flags") + ")";
        } else if (extension instanceof ExtendedKeyUsageExtension) {
          description =
            "Extended key usage (" +
            extension.usages.slice(0, 16).join(", ") +
            ")";
        } else if (extension instanceof SubjectAlternativeNameExtension) {
          description =
            "Subject alternative name (" +
            extension.names.items.length +
            " entries)";
          for (const name of extension.names.items.slice(0, 64 - names.length))
            names.push([name.type, name.value.slice(0, 512)]);
        } else {
          description =
            "Encoded data (" + extension.value.byteLength + " bytes)";
        }
        extensions.push([
          extension.type,
          extension.critical ? "Yes" : "No",
          description,
        ]);
      }
      if (entries.length > 64 || names.length === 64)
        warnings.push(
          "The extension and alternative-name tables show up to 64 rows each.",
        );
    }
    return {
      subject: certificate.subject,
      issuer: certificate.issuer,
      serial: certificate.serialNumber,
      notBefore: new Date(starts).toISOString(),
      notAfter: new Date(ends).toISOString(),
      status:
        now < starts
          ? "Not yet valid"
          : now > ends
            ? "Expired"
            : "Within validity period",
      daysRemaining: (ends - now) / 86400000,
      fingerprint: await hashBytes(certificate.rawData, "SHA-256"),
      signature: certificate.signatureAlgorithm.name,
      publicKey: certificate.publicKey.algorithm.name,
      extensions,
      names,
      warnings,
    };
  } catch {
    throw new Error(
      "The supplied input could not be decoded as one X.509 certificate.",
    );
  }
}
