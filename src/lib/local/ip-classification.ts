import { parseBlock, formatBlock, type Address } from "./ip";

// Special-purpose address-space entries by longest prefix. Registry dates are shown with results.
const registries = {
  32: {
    date: "2026-12-08",
    url: "https://www.iana.org/assignments/iana-ipv4-special-registry/",
  },
  128: {
    date: "2025-10-09",
    url: "https://www.iana.org/assignments/iana-ipv6-special-registry/",
  },
};
const entries = [
  ["0.0.0.0/8", 'This network" ', "No"],
  ["0.0.0.0/32", 'This host on this network" ', "No"],
  ["10.0.0.0/8", "Private-Use ", "No"],
  ["100.64.0.0/10", "Shared Address Space ", "No"],
  ["127.0.0.0/8", "Loopback ", "No"],
  ["169.254.0.0/16", "Link Local ", "No"],
  ["172.16.0.0/12", "Private-Use ", "No"],
  ["192.0.0.0/24", "IETF Protocol Assignments ", "No"],
  ["192.0.0.0/29", "IPv4 Service Continuity Prefix ", "No"],
  ["192.0.0.8/32", "IPv4 dummy address ", "No"],
  ["192.0.0.9/32", "Port Control Protocol Anycast ", "Yes"],
  ["192.0.0.10/32", "Traversal Using Relays around NAT Anycast ", "Yes"],
  ["192.0.0.170/32", "NAT64/DNS64 Discovery ", "No"],
  ["192.0.0.171/32", "NAT64/DNS64 Discovery ", "No"],
  ["192.0.2.0/24", "Documentation (TEST-NET-1) ", "No"],
  ["192.31.196.0/24", "AS112-v4 ", "Yes"],
  ["192.52.193.0/24", "AMT ", "Yes"],
  ["192.88.99.0/24", "Deprecated (6to4 Relay Anycast) ", "Allocation ended"],
  ["192.88.99.2/32", "6a44-relay anycast address ", "No"],
  ["192.168.0.0/16", "Private-Use ", "No"],
  ["192.175.48.0/24", "Direct Delegation AS112 Service ", "Yes"],
  ["198.18.0.0/15", "Benchmarking ", "No"],
  ["198.51.100.0/24", "Documentation (TEST-NET-2) ", "No"],
  ["203.0.113.0/24", "Documentation (TEST-NET-3) ", "No"],
  ["240.0.0.0/4", "Reserved ", "No"],
  ["255.255.255.255/32", "Limited Broadcast ", "No"],
  ["::1/128", "Loopback Address ", "No"],
  ["::/128", "Unspecified Address ", "No"],
  ["::ffff:0:0/96", "IPv4-mapped Address ", "No"],
  ["64:ff9b::/96", "IPv4-IPv6 Translat. ", "Yes"],
  ["64:ff9b:1::/48", "IPv4-IPv6 Translat. ", "No"],
  ["100::/64", "Discard-Only Address Block ", "No"],
  ["100:0:0:1::/64", "Dummy IPv6 Prefix ", "No"],
  ["2001::/23", "IETF Protocol Assignments ", "No"],
  ["2001::/32", "TEREDO ", "Varies"],
  ["2001:1::1/128", "Port Control Protocol Anycast ", "Yes"],
  ["2001:1::2/128", "Traversal Using Relays around NAT Anycast ", "Yes"],
  ["2001:1::3/128", "DNS-SD Service Registration Protocol Anycast ", "Yes"],
  ["2001:2::/48", "Benchmarking ", "No"],
  ["2001:3::/32", "AMT ", "Yes"],
  ["2001:4:112::/48", "AS112-v6 ", "Yes"],
  ["2001:10::/28", "Deprecated (previously ORCHID) ", "Allocation ended"],
  ["2001:20::/28", "ORCHIDv2 ", "Yes"],
  [
    "2001:30::/28",
    "Drone Remote ID Protocol Entity Tags (DETs) Prefix ",
    "Yes",
  ],
  ["2001:db8::/32", "Documentation ", "No"],
  ["2002::/16", "6to4 ", "Varies"],
  ["2620:4f:8000::/48", "Direct Delegation AS112 Service ", "Yes"],
  ["3fff::/20", "Documentation ", "No"],
  ["5f00::/16", "Segment Routing (SRv6) SIDs ", "No"],
  ["fc00::/7", "Unique-Local ", "No"],
  ["fe80::/10", "Link-Local Unicast ", "No"],
]
  .map(([cidr, label, reachability]) => ({
    block: parseBlock(cidr),
    label: label.trim().replace(/^"|"$/g, ""),
    reachability,
  }))
  .sort((a, b) => b.block.prefix - a.block.prefix);
const multicast = [parseBlock("224.0.0.0/4"), parseBlock("ff00::/8")];
const globalV6 = parseBlock("2000::/3");

export function classifyIp(address: Address) {
  const matches = (block: ReturnType<typeof parseBlock>) =>
    address.width === block.width &&
    address.value >= block.start &&
    address.value <= block.end;
  const entry = entries.find(({ block }) => matches(block));
  const group = multicast.find(matches);
  const registry = registries[address.width];
  return {
    classification:
      entry?.label ??
      (group
        ? "Multicast"
        : address.width === 32
          ? "Public unicast range"
          : matches(globalV6)
            ? "Global unicast range"
            : "Reserved address range"),
    range: entry
      ? formatBlock(entry.block)
      : group
        ? formatBlock(group)
        : undefined,
    reachability: entry?.reachability ?? "Not listed",
    registry,
  };
}
