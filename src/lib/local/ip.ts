export type AddressWidth = 32 | 128;
export type Address = { width: AddressWidth; value: bigint };
export type Block = {
  width: AddressWidth;
  prefix: number;
  start: bigint;
  end: bigint;
};

function parseV4(input: string) {
  const octets = input.split(".");
  if (
    octets.length !== 4 ||
    octets.some(
      (octet) => !/^(0|[1-9]\d{0,2})$/.test(octet) || Number(octet) > 255,
    )
  ) {
    throw new Error(
      "Enter an IPv4 address with four decimal octets from 0 to 255.",
    );
  }
  return octets.reduce((value, octet) => (value << 8n) + BigInt(octet), 0n);
}

export function parseAddress(input: string): Address {
  let text = input.trim();
  if (!text.includes(":")) return { width: 32, value: parseV4(text) };
  if (text.includes(".")) {
    const tailStart = text.lastIndexOf(":") + 1;
    const address = parseV4(text.slice(tailStart));
    text =
      text.slice(0, tailStart) +
      (address >> 16n).toString(16) +
      ":" +
      (address & 65535n).toString(16);
  }
  const halves = text.split("::");
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves[1] ? halves[1].split(":") : [];
  const missing = 8 - head.length - tail.length;
  if (
    halves.length > 2 ||
    (halves.length === 1 && missing !== 0) ||
    (halves.length === 2 && missing < 1) ||
    [...head, ...tail].some((group) => !/^[0-9a-f]{1,4}$/i.test(group))
  ) {
    throw new Error("Enter a valid IPv6 address without a zone identifier.");
  }
  const groups = [...head, ...Array<string>(missing).fill("0"), ...tail];
  return {
    width: 128,
    value: groups.reduce(
      (value, group) => (value << 16n) + BigInt("0x" + group),
      0n,
    ),
  };
}

export function formatAddress(
  value: bigint,
  width: AddressWidth,
  expanded = false,
): string {
  if (width === 32)
    return [24n, 16n, 8n, 0n]
      .map((shift) => String((value >> shift) & 255n))
      .join(".");
  const groups = value.toString(16).padStart(32, "0").match(/.{4}/g)!;
  if (expanded) return groups.join(":");
  if (value >> 32n === 65535n)
    return "::ffff:" + formatAddress(value & 0xffffffffn, 32);
  const short = groups.map((group) => parseInt(group, 16).toString(16));
  let bestStart = 0;
  let bestLength = 1;
  let start = 0;
  for (let index = 0; index <= short.length; index++) {
    if (short[index] === "0") continue;
    if (index - start > bestLength) {
      bestStart = start;
      bestLength = index - start;
    }
    start = index + 1;
  }
  return bestLength === 1
    ? short.join(":")
    : short.slice(0, bestStart).join(":") +
        "::" +
        short.slice(bestStart + bestLength).join(":");
}

export function parsePrefix(text: string, width: AddressWidth) {
  if (!/^(0|[1-9]\d{0,2})$/.test(text) || Number(text) > width) {
    throw new Error("Enter a prefix length from 0 to " + width + ".");
  }
  return Number(text);
}

function blockAt({ value, width }: Address, prefix: number): Block {
  const hostBits = BigInt(width - prefix);
  const start = (value >> hostBits) << hostBits;
  return { width, prefix, start, end: start + (1n << hostBits) - 1n };
}

export function parseBlock(input: string): Block {
  const parts = input.trim().split("/");
  if (parts.length !== 2)
    throw new Error("Enter an IP address followed by a CIDR prefix.");
  const address = parseAddress(parts[0]);
  return blockAt(address, parsePrefix(parts[1], address.width));
}

export function formatBlock(block: Block) {
  return formatAddress(block.start, block.width) + "/" + block.prefix;
}

export function subnet(block: Block) {
  const { width, prefix, start, end } = block;
  const conventionalV4 = width === 32 && prefix < 31;
  return {
    network: formatBlock(block),
    first: formatAddress(start, width),
    last: formatAddress(end, width),
    addresses: (end - start + 1n).toString(),
    ...(width === 32 && {
      mask: formatAddress(0xffffffffn - (end - start), 32),
      ...(conventionalV4 && { broadcast: formatAddress(end, 32) }),
      firstUsable: formatAddress(conventionalV4 ? start + 1n : start, 32),
      lastUsable: formatAddress(conventionalV4 ? end - 1n : end, 32),
      usable: (end - start + (conventionalV4 ? -1n : 1n)).toString(),
    }),
  };
}

export function wildcardMask(text: string) {
  const input = text.trim();
  let block: Block;
  if (input.includes("/") && !input.startsWith("/")) {
    block = parseBlock(input);
    if (block.width !== 32) throw new Error("Enter an IPv4 mask or prefix.");
  } else if (input.includes(".")) {
    const mask = parseV4(input);
    const host = 0xffffffffn ^ mask;
    if ((host & (host + 1n)) !== 0n)
      throw new Error("The subnet mask must have contiguous leading ones.");
    block = blockAt(
      { value: 0n, width: 32 },
      32 - (host === 0n ? 0 : host.toString(2).length),
    );
  } else {
    block = blockAt(
      { value: 0n, width: 32 },
      parsePrefix(input.replace(/^\//, ""), 32),
    );
  }
  const wildcard = block.end - block.start;
  return {
    prefix: "/" + block.prefix,
    mask: formatAddress(0xffffffffn ^ wildcard, 32),
    wildcard: formatAddress(wildcard, 32),
  };
}

export function coverRange(first: Address, last: Address): Block[] {
  if (first.width !== last.width)
    throw new Error("Both addresses must use the same IP version.");
  if (first.value > last.value)
    throw new Error(
      "The start address must come before or equal the end address.",
    );
  const width = first.width;
  const blocks: Block[] = [];
  for (let cursor = first.value; cursor <= last.value;) {
    const alignment =
      cursor === 0n ? width : (cursor & -cursor).toString(2).length - 1;
    const remaining = (last.value - cursor + 1n).toString(2).length - 1;
    const block = blockAt(
      { value: cursor, width },
      width - Math.min(alignment, remaining),
    );
    blocks.push(block);
    cursor = block.end + 1n;
  }
  return blocks;
}

export function aggregateBlocks(blocks: Block[]) {
  const ordered = [...blocks].sort(
    (a, b) =>
      a.width - b.width || (a.start < b.start ? -1 : a.start > b.start ? 1 : 0),
  );
  const ranges: Block[] = [];
  for (const block of ordered) {
    const previous = ranges.at(-1);
    if (
      previous &&
      previous.width === block.width &&
      block.start <= previous.end + 1n
    ) {
      if (block.end > previous.end) previous.end = block.end;
    } else {
      ranges.push({ ...block });
    }
  }
  return ranges.flatMap(({ width, start, end }) =>
    coverRange({ width, value: start }, { width, value: end }),
  );
}

export function relateBlocks(a: Block, b: Block) {
  if (a.width !== b.width) return "Different IP versions";
  if (a.start === b.start && a.end === b.end) return "Equal";
  if (a.start <= b.start && a.end >= b.end) return "First contains second";
  if (b.start <= a.start && b.end >= a.end) return "Second contains first";
  if (a.end + 1n === b.start || b.end + 1n === a.start) return "Adjacent";
  return "Disjoint";
}

export function planVlsm(
  network: Block,
  requests: { name: string; hosts: bigint }[],
  smallBlocks = false,
) {
  if (network.width !== 32)
    throw new Error("VLSM planning requires an IPv4 network.");
  const names = new Set<string>();
  const sizes = requests
    .map((request) => {
      if (!request.name || names.has(request.name.toLowerCase()))
        throw new Error("Use a unique name for each subnet.");
      names.add(request.name.toLowerCase());
      if (request.hosts < 1n || request.hosts > 0xfffffffen) {
        throw new Error(
          "Host requirements must be positive and fit in an IPv4 network.",
        );
      }
      const required =
        smallBlocks && request.hosts <= 2n ? request.hosts : request.hosts + 2n;
      const hostBits = (required - 1n).toString(2).length;
      return { ...request, prefix: required === 1n ? 32 : 32 - hostBits };
    })
    .sort((a, b) => a.prefix - b.prefix);
  let cursor = network.start;
  const allocations = sizes.map((request) => {
    const block = blockAt({ width: 32, value: cursor }, request.prefix);
    if (block.end > network.end)
      throw new Error(
        "The requested subnets do not fit inside the parent network.",
      );
    cursor = block.end + 1n;
    return { ...request, block };
  });
  const unused =
    cursor > network.end
      ? []
      : coverRange(
          { width: 32, value: cursor },
          { width: 32, value: network.end },
        );
  return { allocations, unused };
}

export function formatMac(input: string) {
  const raw = input.trim().toLowerCase();
  if (
    !/^(?:[a-f0-9]{12}|[a-f0-9]{2}(?::[a-f0-9]{2}){5}|[a-f0-9]{2}(?:-[a-f0-9]{2}){5}|[a-f0-9]{4}(?:\.[a-f0-9]{4}){2})$/.test(
      raw,
    )
  ) {
    throw new Error("Enter a 48-bit MAC address with 12 hexadecimal digits.");
  }
  const pairs = raw.replace(/[:.-]/g, "").match(/../g)!;
  const first = parseInt(pairs[0], 16);
  return {
    colon: pairs.join(":"),
    hyphen: pairs.join("-"),
    dotted: pairs.join("").match(/.{4}/g)!.join("."),
    delivery:
      first & 1
        ? pairs.every((pair) => pair === "ff")
          ? "Broadcast"
          : "Multicast"
        : "Unicast",
    administration:
      first & 2 ? "Locally administered" : "Universally administered",
  };
}
