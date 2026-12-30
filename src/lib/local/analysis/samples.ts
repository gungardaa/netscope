import { fromHex } from "../encoding";

export function sampleCapture() {
  const frames = [
    fromHex(
      "02000000000202000000000108004500001c0001000040010000c0000201c63364020800000000010001",
    ),
    fromHex(
      "02000000000102000000000208004500001c0002000040010000c6336402c00002010000000000010001",
    ),
  ];
  const bytes = new Uint8Array(
    24 + frames.reduce((sum, frame) => sum + 16 + frame.length, 0),
  );
  const view = new DataView(bytes.buffer);
  view.setUint32(0, 0xa1b2c3d4, true);
  view.setUint16(4, 2, true);
  view.setUint16(6, 4, true);
  view.setUint32(16, 65535, true);
  view.setUint32(20, 1, true);
  let offset = 24;
  frames.forEach((frame, index) => {
    view.setUint32(offset, 1780000000 + index, true);
    view.setUint32(offset + 8, frame.length, true);
    view.setUint32(offset + 12, frame.length, true);
    bytes.set(frame, offset + 16);
    offset += 16 + frame.length;
  });
  return bytes;
}

export const sampleHar = JSON.stringify({
  log: {
    version: "1.2",
    creator: { name: "NetScope synthetic sample", version: "1" },
    entries: [
      {
        time: 85,
        request: {
          method: "GET",
          url: "https://example.com/index?view=sample",
        },
        response: { status: 200, bodySize: 410, content: { size: 950 } },
        timings: { dns: 12, connect: 21, send: 1, wait: 41, receive: 10 },
      },
      {
        time: 24,
        request: { method: "GET", url: "https://example.com/about" },
        response: { status: 304, bodySize: 0, content: { size: -1 } },
        timings: { send: 1, wait: 22, receive: 1 },
      },
      {
        time: 120,
        request: { method: "GET", url: "https://example.org/sample" },
        response: { status: 404, bodySize: 221, content: { size: 221 } },
        timings: { send: 2, wait: 113, receive: 5 },
      },
    ],
  },
});
