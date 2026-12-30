import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import { z } from "zod";
import { parseAddress, formatAddress } from "@/lib/local/ip";
import { classifyIp } from "@/lib/local/ip-classification";
import { recordTypes, resolvers } from "./types";

const label = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;
const rawDomain = /^[\p{L}\p{N}\p{M}_.\-\u3002\uff0e\uff61]+$/u;

export function normalizeDomain(value: string) {
  const text = value.trim();
  if (!rawDomain.test(text)) return null;
  const ascii = domainToASCII(text).toLowerCase().replace(/\.$/, "");
  if (
    !ascii ||
    ascii.length > 253 ||
    isIP(ascii) ||
    !ascii.split(".").every((part) => label.test(part))
  )
    return null;
  return ascii;
}

export function normalizePublicIp(value: string) {
  const text = value.trim();
  if (!isIP(text) || text.includes("%")) return null;
  let address = parseAddress(text);
  if (address.width === 128 && address.value >> 32n === 65535n) {
    address = { width: 32, value: address.value & 0xffffffffn };
  }
  const info = classifyIp(address);
  if (
    info.reachability !== "Yes" &&
    info.classification !== "Public unicast range" &&
    info.classification !== "Global unicast range"
  )
    return null;
  return {
    ip: formatAddress(address.value, address.width),
    family: address.width === 32 ? ("IPv4" as const) : ("IPv6" as const),
  };
}

export function reverseName(value: string) {
  const { value: address, width } = parseAddress(value);
  const labels =
    width === 32
      ? formatAddress(address, 32).split(".")
      : address.toString(16).padStart(32, "0").split("");
  return (
    labels.reverse().join(".") + (width === 32 ? ".in-addr.arpa" : ".ip6.arpa")
  );
}

const domain = z
  .string()
  .max(1024)
  .transform((value, context) => {
    const normalized = normalizeDomain(value);
    if (!normalized) {
      context.addIssue({
        code: "custom",
        message: "Enter a valid DNS name without a URL or port.",
      });
      return z.NEVER;
    }
    return normalized;
  });
const ip = z
  .string()
  .trim()
  .max(45)
  .refine(
    (value) => isIP(value) !== 0 && !value.includes("%"),
    "Enter an IPv4 or IPv6 address.",
  );
const resolver = z.enum(
  Object.keys(resolvers) as [
    keyof typeof resolvers,
    ...Array<keyof typeof resolvers>,
  ],
);
const recordType = z.enum(
  Object.keys(recordTypes) as [
    keyof typeof recordTypes,
    ...Array<keyof typeof recordTypes>,
  ],
);

export const dnsInput = z.discriminatedUnion("mode", [
  z.strictObject({
    mode: z.literal("lookup"),
    name: domain,
    type: recordType,
    resolver,
  }),
  z.strictObject({ mode: z.literal("overview"), name: domain, resolver }),
  z.strictObject({
    mode: z.literal("compare"),
    name: domain,
    type: recordType,
  }),
  z.strictObject({ mode: z.literal("reverse"), ip, resolver }),
]);
export type DnsInput = z.output<typeof dnsInput>;

export const rdapInput = z
  .strictObject({
    query: z.string().trim().min(1).max(1024),
  })
  .transform(({ query }, context) => {
    if (isIP(query)) {
      const address = normalizePublicIp(query);
      if (address)
        return {
          kind: "ip" as const,
          value: address.ip,
          family: address.family,
        };
      context.addIssue({
        code: "custom",
        message: "Enter a globally scoped IP address for a registry lookup.",
      });
      return z.NEVER;
    }
    const name = normalizeDomain(query);
    if (name?.includes(".") && !name.includes("_"))
      return { kind: "domain" as const, value: name };
    context.addIssue({
      code: "custom",
      message: "Enter a registered domain name or a public IP address.",
    });
    return z.NEVER;
  });
export type RdapInput = z.output<typeof rdapInput>;
