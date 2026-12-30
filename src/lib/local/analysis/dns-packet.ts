import { formatAddress } from "../ip";

const types: Record<number, string> = {
  1: "A",
  2: "NS",
  5: "CNAME",
  6: "SOA",
  12: "PTR",
  15: "MX",
  16: "TXT",
  28: "AAAA",
  33: "SRV",
  41: "OPT",
  43: "DS",
  46: "RRSIG",
  48: "DNSKEY",
  257: "CAA",
};

export function ipAddress(view: DataView, start: number, bytes: 4 | 16) {
  let value = 0n;
  for (let index = start; index < start + bytes; index += 4)
    value = (value << 32n) | BigInt(view.getUint32(index));
  return formatAddress(value, bytes === 4 ? 32 : 128);
}

export function decodeDns(bytes: Uint8Array) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const fail = () => new Error("The DNS message is truncated or malformed.");
  const ensure = (at: number, size: number, end = bytes.length) => {
    if (at + size > end) throw fail();
  };
  function name(
    start: number,
    end = bytes.length,
  ): { value: string; next: number } {
    const labels: string[] = [];
    let at = start;
    let next: number | undefined;
    let length = 1;
    let jumps = 0;
    for (;;) {
      ensure(at, 1, end);
      const size = bytes[at];
      if (size === 0)
        return { value: labels.join(".") || ".", next: next ?? at + 1 };
      if ((size & 0xc0) === 0xc0) {
        ensure(at, 2, end);
        const pointer = ((size & 0x3f) << 8) | bytes[at + 1];
        if (pointer < 12 || pointer >= at || ++jumps > 32) throw fail();
        next ??= at + 2;
        end = at;
        at = pointer;
      } else {
        if (size > 63 || (length += size + 1) > 255) throw fail();
        ensure(at + 1, size, end);
        labels.push(
          Array.from(bytes.subarray(at + 1, at + 1 + size), (byte) =>
            byte >= 33 && byte <= 126 && byte !== 46
              ? String.fromCharCode(byte)
              : "�",
          ).join(""),
        );
        at += size + 1;
      }
    }
  }
  ensure(0, 12);
  const flags = view.getUint16(2);
  const questions = view.getUint16(4);
  const counts = [view.getUint16(6), view.getUint16(8), view.getUint16(10)];
  const total = questions + counts.reduce((sum, count) => sum + count, 0);
  if (total > 256)
    throw new Error("This DNS message has more than 256 entries.");
  const rows = [
    ["Transaction ID", "0x" + view.getUint16(0).toString(16).padStart(4, "0")],
    ["Message", flags & 0x8000 ? "Response" : "Query"],
    ["Opcode", String((flags >> 11) & 15)],
    ["Response code", String(flags & 15)],
    ["Truncated flag", flags & 0x0200 ? "Set" : "Clear"],
    ["Questions", String(questions)],
    ["Answers", String(counts[0])],
    ["Authority records", String(counts[1])],
    ["Additional records", String(counts[2])],
  ];
  let cursor = 12;
  for (let index = 0; index < questions; index++) {
    const question = name(cursor);
    cursor = question.next;
    ensure(cursor, 4);
    const type = view.getUint16(cursor);
    if (index < 12)
      rows.push([
        "Question " + (index + 1),
        question.value +
          " · " +
          (types[type] ?? "Type " + type) +
          " · class " +
          view.getUint16(cursor + 2),
      ]);
    cursor += 4;
  }
  for (let index = 0; index < total - questions; index++) {
    const owner = name(cursor);
    cursor = owner.next;
    ensure(cursor, 10);
    const type = view.getUint16(cursor);
    const ttl = view.getUint32(cursor + 4);
    const size = view.getUint16(cursor + 8);
    const data = cursor + 10;
    ensure(data, size);
    cursor = data + size;
    if (index < counts[0] && index < 16) {
      let detail = size + " RDATA bytes";
      if (type === 1 || type === 28) {
        if (size !== (type === 1 ? 4 : 16)) throw fail();
        detail = ipAddress(view, data, size as 4 | 16);
      } else if (type === 2 || type === 5 || type === 12 || type === 15) {
        if (type === 15) ensure(data, 2, cursor);
        const target = name(data + (type === 15 ? 2 : 0), cursor);
        if (target.next !== cursor) throw fail();
        detail =
          type === 15
            ? view.getUint16(data) + " · " + target.value
            : target.value;
      }
      rows.push([
        "Answer " + (index + 1),
        owner.value +
          " · " +
          (types[type] ?? "Type " + type) +
          " · TTL " +
          ttl +
          " s · " +
          detail,
      ]);
    }
  }
  return rows;
}
