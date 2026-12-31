import { sampleCapture } from "../../src/lib/local/analysis/samples";

export function ipv4DnsFrame() {
  const frame = Buffer.from(
    "020000000002020000000001810000030800" +
      "450000490001000040110000c0000201c6336402" +
      "0035a00000350000" +
      "123481800001000100000000076578616d706c6503636f6d0000010001c00c000100010000003c0004c0000205",
    "hex",
  );
  return Uint8Array.from(frame);
}

export function ipv6TcpFrame() {
  return Uint8Array.from(
    Buffer.from(
      "60000000001c0040" +
        "20010db8000000000000000000000001" +
        "20010db8000000000000000000000002" +
        "0600000000000000" +
        "c35001bb00000001000000005002100000000000",
      "hex",
    ),
  );
}

export function mixedCaptureFixture() {
  const sample = sampleCapture();
  const original = new DataView(sample.buffer);
  const firstSecond = original.getUint32(24, true);
  const extraIcmp = sample.slice(40, 40 + original.getUint32(32, true));
  extraIcmp[14 + 12 + 3] = 3; // Change the last byte of the Ethernet frame's IPv4 source address.
  const extraFrames = [extraIcmp, ipv4DnsFrame()];
  const length = extraFrames.reduce(
    (size, frame) => size + 16 + frame.length,
    sample.length,
  );
  const capture = new Uint8Array(length);
  capture.set(sample);
  const view = new DataView(capture.buffer);
  let offset = sample.length;
  extraFrames.forEach((frame, index) => {
    view.setUint32(offset, firstSecond + index + 2, true);
    view.setUint32(offset + 8, frame.length, true);
    view.setUint32(offset + 12, frame.length, true);
    capture.set(frame, offset + 16);
    offset += 16 + frame.length;
  });
  return capture;
}

export function packetNgFixture(little = false) {
  const frame = ipv4DnsFrame();
  const padding = (4 - (frame.length % 4)) % 4;
  const enhancedLength = 32 + frame.length + padding;
  const simpleLength = 16 + frame.length + padding;
  const bytes = new Uint8Array(28 + 40 + enhancedLength + simpleLength + 12);
  const view = new DataView(bytes.buffer);
  function block(at: number, type: number, length: number) {
    view.setUint32(at, type, little);
    view.setUint32(at + 4, length, little);
    view.setUint32(at + length - 4, length, little);
  }
  block(0, 0x0a0d0d0a, 28);
  view.setUint32(8, 0x1a2b3c4d, little);
  view.setUint16(12, 1, little);
  view.setBigInt64(16, -1n, little);
  block(28, 1, 40);
  view.setUint16(36, 1, little);
  view.setUint32(40, 65535, little);
  view.setUint16(44, 9, little);
  view.setUint16(46, 1, little);
  view.setUint8(48, 3);
  view.setUint16(52, 14, little);
  view.setUint16(54, 8, little);
  // Leave tsresol and tsoffset options followed by the block trailer.
  view.setBigInt64(56, 1n, little);
  const enhanced = 68;
  block(enhanced, 6, enhancedLength);
  view.setUint32(enhanced + 16, 2500, little);
  view.setUint32(enhanced + 20, frame.length, little);
  view.setUint32(enhanced + 24, frame.length, little);
  bytes.set(frame, enhanced + 28);
  const simple = enhanced + enhancedLength;
  block(simple, 3, simpleLength);
  view.setUint32(simple + 8, frame.length, little);
  bytes.set(frame, simple + 12);
  block(simple + simpleLength, 0x00000bad, 12);
  return bytes;
}

export const protectedHar = JSON.stringify({
  log: {
    entries: [
      {
        startedDateTime: "2026-01-01T00:00:00.000Z",
        time: 123,
        request: {
          method: "GET",
          url: "https://secret-user:secret-password@example.com/private-path?token=secret-query#private-fragment",
          cookies: [{ name: "session", value: "secret-cookie" }],
          headers: [{ name: "Authorization", value: "secret-header" }],
          postData: { text: "secret-request-payload" },
        },
        response: {
          status: 200,
          bodySize: 50,
          content: { size: 110, text: "secret-response-payload" },
        },
        timings: { dns: -1, connect: 4, wait: 118, receive: 1 },
      },
      {
        time: -1,
        request: { method: "POST", url: "https://example.org/hidden" },
        response: { status: 429, bodySize: -1 },
      },
      { request: {} },
    ],
  },
});

export const mixedLog = [
  '192.0.2.12 - - [01/Jan/2026:08:00:00 +0000] "GET /api/health?token=secret-access HTTP/1.1" 200 17',
  JSON.stringify({
    timestamp: "2026-01-01T08:02:01Z",
    level: "warn",
    message: "Retry connection password=secret-json",
  }),
  "2026-01-01T08:03:00Z WARN Retry connection password=secret-text",
  "worker started with no timestamp",
].join("\n");
