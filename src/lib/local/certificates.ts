import { hashBytes } from "./crypto-tools";

export async function readCertificate(pem: string, now = Date.now()) {
  if (
    pem.length > 65536 ||
    !/^\s*-----BEGIN CERTIFICATE-----\s+[a-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*$/i.test(
      pem,
    )
  )
    throw new Error(
      "Supply one PEM certificate. Private keys and bundles are unsupported.",
    );
  await import("reflect-metadata");
  const { X509Certificate } = await import("@peculiar/x509");
  try {
    const certificate = new X509Certificate(pem.trim());
    const starts = certificate.notBefore.getTime();
    const ends = certificate.notAfter.getTime();
    if (!Number.isFinite(starts) || !Number.isFinite(ends) || ends < starts)
      throw new Error("Invalid validity dates");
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
    };
  } catch {
    throw new Error(
      "The supplied PEM could not be decoded as an X.509 certificate.",
    );
  }
}
