# NetScope

NetScope is a free, open-source web toolkit for network diagnostics, defensive security, packet and file analysis, and everyday developer tasks. Its browser tools work without an account, database, or paid API.

[Live demo](https://ardanareswara-netscope.vercel.app/) · [Issue tracker](https://github.com/gungardaa/netscope/issues)

The live catalog includes 54 tools across six categories.

## Try it

1. Search the directory for **PCAP Analyzer**.
2. Select **Use the built-in sample** and choose **Run**.
3. Review the protocol distribution, top conversations, and packet timeline.

[Desktop directory screenshot](docs/screenshots/directory.png) · [Mobile PCAP sample screenshot](docs/screenshots/pcap-mobile.png)

## Available tools

- **IP and subnet**. Subnet Calculator, VLSM Calculator, Wildcard Mask Converter, IP Format Converter, CIDR Aggregator, IP Range to CIDR, CIDR Overlap and Containment, IP Address Classification, and MAC Address Utility.
- **Developer utilities**. Password Generator, Password Strength Guide, Hash Generator, JWT Decoder, Encode and Decode, QR Code Generator, JSON Formatter and Validator, Text Diff, Timestamp Converter, and UUID Generator and Inspector.
- **DNS and registration**. DNS Lookup, Domain DNS Overview, DNS Resolver Comparison, RDAP Registration Lookup, Reverse DNS, and Public IP Information on enabled Vercel deployments. RDAP supports `.com` and `.net` registrations and IP allocations served directly by ARIN.
- **Network diagnostics**. Host Information, DNS Response Test, Connection Diagnostics, and Traceroute Visualizer. Traceroute Visualizer imports Windows and Unix reports in the browser.
- **Defensive security tools**. Security Headers, Cookie Flag Inspector, Certificate Expiry, WAF and CDN Indicators, Web Technology Indicators, URL Safety Inspector, Configuration Review, and Exposure Report Import. These tools process pasted data and imports in the browser.
- **Public security lookups**. DNS Security and Hygiene, Email Security Records, Package Advisory Check, CVE Lookup, and KEV and EPSS Lookup. Package Advisory Check sends the selected package name, ecosystem, and exact version to OSV.
- **Packet, file, and log analysis**. PCAP Analyzer, Packet Frame Decoder, Hex Viewer, Entropy Inspector, X.509 Certificate Decoder, File Inspector, String and IOC Extractor, Log Analyzer, Regex Tester, Data Pipeline, and HAR Analyzer. Imported files stay in the browser, and analysis can be canceled.
- **Personal workspace and reporting**. Open starred tools from the Favorites page. Defensive Report Builder turns saved check summaries into Markdown, JSON, or a printable report.

MAC Address Utility formats addresses and identifies their address bits. JWT Decoder shows unverified claims. Hash Generator supports SHA-256, SHA-384, and SHA-512 for text and files up to 16 MiB.

PCAP Analyzer reads PCAP and PCAPNG files up to 16 MiB. Packet analysis covers supported network headers and complete DNS messages. HAR Analyzer summarizes requests by origin and withholds URL credentials, paths, query data, headers, and payloads.

## Limits

NetScope supports on-demand lookups and local imports. Live TLS, direct website checks, routing lookups, and bulk scans are outside the public catalog. Results describe the observed source, time, and coverage. Provider quotas and the hosting plan can make online checks temporarily unavailable.

## Privacy and responsible use

Local tools process inputs on your device. Each online tool identifies the data it sends and the source it contacts. Favorites stay in this browser. History is opt-in and saves selected summaries only. Use **Workspace** to clear favorites or saved summaries and reset browser preferences.

Use network diagnostics and security checks only where you have the necessary authorization. Results should be interpreted alongside their measurement methods and limitations.

## Development

Use Node.js 22 and npm. Install the locked dependencies and start the local development server.

```sh
npm ci
npm run dev
```

Open [localhost:3000](http://localhost:3000) to view the tool directory. Run the local quality checks with the commands below. Playwright runs against the local production build.

```sh
npm run format:check
npm run lint
npm run typecheck
npm run test
npm run build
npx playwright install chromium
npm run test:e2e
```

Set `NETSCOPE_REPOSITORY_URL` and `NETSCOPE_ISSUE_TRACKER_URL` to public HTTPS links before building to show them on About and Feedback. Vercel deployments can enable the reviewed network lookups with `NETSCOPE_ENABLE_NETWORK_TOOLS=1` and the security lookups with `NETSCOPE_ENABLE_SECURITY_PROVIDER_TOOLS=1` at build and runtime. The deployment uses Vercel Hobby for personal, non-commercial use. [Vercel Hobby](https://vercel.com/docs/plans/hobby)

## Data sources and credits

DNS data comes from Cloudflare and Google Public DNS. IANA registries provide address classification and registration bootstrap data. NetScope uses Verisign and ARIN for the reviewed registration lookups. [Cloudflare](https://developers.cloudflare.com/1.1.1.1/), [Google Public DNS](https://developers.google.com/speed/public-dns/), [IANA](https://www.iana.org/protocols), [Verisign RDAP terms](https://www1.verisign.com/legal-center/rdap-terms/), [ARIN lookup terms](https://www.arin.net/resources/registry/whois/tou/)

Advisory and exploitation data comes from OSV, NIST NVD, CISA KEV, and FIRST EPSS. This product uses data from the NVD API but is not endorsed or certified by the NVD. [OSV](https://osv.dev/), [NVD](https://nvd.nist.gov/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://www.first.org/epss/)

NetScope uses Next.js, React, Tailwind CSS, the Geist typeface, and Lucide icons. [Next.js](https://nextjs.org/), [React](https://react.dev/), [Tailwind CSS](https://tailwindcss.com/), [Geist](https://vercel.com/font), [Lucide](https://lucide.dev/)

## Reporting a problem

Include the tool name, browser, steps to reproduce, expected result, and actual result. Use a small synthetic example and leave out passwords, tokens, private addresses, and raw logs. [Open the issue tracker](https://github.com/gungardaa/netscope/issues)

## License

NetScope is licensed under the [MIT License](LICENSE). Third-party packages, fonts, and data retain their own license terms.
