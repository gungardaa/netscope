export const exampleAnswer = {
  Status: 0,
  AD: true,
  CD: false,
  TC: false,
  Question: [{ name: "example.com.", type: 1 }],
  Answer: [{ name: "example.com.", type: 1, TTL: 300, data: "192.0.2.10" }],
};
export const dnsMissing = {
  Status: 0,
  AD: false,
  TC: false,
  Authority: [{ name: "example.com." }],
};
export const dnsNxDomain = { Status: 3, AD: true, TC: false };

export const domainBootstrap = {
  services: [
    [["com"], ["https://rdap.verisign.com/com/v1/"]],
    [["net"], ["https://rdap.verisign.com/net/v1/"]],
    [["org"], ["https://rdap.example.org/registry/"]],
  ],
};
export const ipBootstrap = {
  services: [
    [["8.0.0.0/8", "2600::/12"], ["https://rdap.arin.net/registry/"]],
    [["8.8.4.0/24"], ["https://unreviewed.example/registry/"]],
  ],
};
export const domainRecord = {
  objectClassName: "domain",
  ldhName: "EXAMPLE.COM",
  handle: "EXAMPLE-COM",
  status: ["client transfer prohibited"],
  events: [{ eventAction: "registration", eventDate: "1995-08-14T04:00:00Z" }],
  nameservers: [{ ldhName: "A.IANA-SERVERS.NET" }],
  entities: [
    { vcardArray: ["vcard", [["email", {}, "text", "contact@example.com"]]] },
  ],
  links: [{ href: "http://unreviewed.example/" }],
  redacted: [{ name: { type: "Registrant Contact" } }],
};

export function providerResponse(
  data: unknown,
  status = 200,
  media = "application/json",
) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": media },
  });
}
