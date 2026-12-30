# NetScope

NetScope is an open-source web toolkit for network diagnostics, cybersecurity, digital forensics, and everyday developer tasks.

The project aims to provide practical tools that are free, accessible, and easy to understand. It is designed to run in a browser with no account, subscription, database, or AI requirement.

## Project status

Use search or category navigation to open an available tool. The local catalog includes browser tools and public provider lookups. Provider modes require verification before they are enabled on Vercel.

## Available tools

- **IP and subnet**. Subnet Calculator, VLSM Calculator, Wildcard Mask Converter, IP Format Converter, CIDR Aggregator, IP Range to CIDR, CIDR Overlap and Containment, IP Address Classification, and MAC Address Utility.
- **Developer utilities**. Password Generator, Password Strength Guide, Hash Generator, JWT Decoder, Encode and Decode, QR Code Generator, JSON Formatter and Validator, Text Diff, Timestamp Converter, and UUID Generator and Inspector.
- **DNS and registration**. DNS Lookup, Domain DNS Overview, DNS Resolver Comparison, RDAP Registration Lookup, and Reverse DNS. RDAP supports `.com` and `.net` registrations and IP allocations served directly by ARIN.
- **Network diagnostics**. Host Information, DNS Response Test, Connection Diagnostics, and Traceroute Visualizer. Traceroute Visualizer imports Windows and Unix reports in the browser.
- **Defensive security tools**. Security Headers, Cookie Flag Inspector, Certificate Expiry, WAF and CDN Indicators, Web Technology Indicators, URL Safety Inspector, Configuration Review, and Exposure Report Import. These tools process pasted data and imports in the browser.
- **Public security lookups in the local build**. DNS Security and Hygiene, Email Security Records, Package Advisory Check, CVE Lookup, and KEV and EPSS Lookup. Package Advisory Check shares only one selected package’s coordinates with OSV.
- **Packet, file, and log analysis**. PCAP Analyzer, Packet Frame Decoder, Hex Viewer, Entropy Inspector, X.509 Certificate Decoder, File Inspector, String and IOC Extractor, Log Analyzer, Regex Tester, Data Pipeline, and HAR Analyzer. Imported files stay in the browser, and analysis can be canceled.

MAC Address Utility formats addresses and identifies their address bits. JWT Decoder shows unverified claims. Hash Generator supports SHA-256, SHA-384, and SHA-512 for text and files up to 16 MiB.

PCAP Analyzer reads PCAP and PCAPNG files up to 16 MiB. Packet analysis covers supported network headers and complete DNS messages. HAR Analyzer summarizes requests by origin and withholds URL credentials, paths, query data, headers, and payloads.

## Planned tool categories

- Routing and additional domain tools

The final tool list will reflect working and tested features. Some network operations depend on the capabilities of the hosting environment and external data sources.

## Planned technology

- Next.js and TypeScript
- Tailwind CSS
- Browser-based local processing
- Next.js API routes for supported online tools
- Vercel hosting

## Privacy and responsible use

NetScope is intended for education, troubleshooting, and authorized defensive assessment. Local analysis tools are designed to process files and text directly on the user's device. Online tools will identify their data sources and explain which operations contact external services.

Use network diagnostics and security checks only where you have the necessary authorization. Results should be interpreted alongside their measurement methods and limitations.

## Development

Use Node.js 22 and npm. Install the locked dependencies and start the local development server.

```sh
npm ci
npm run dev
```

Open [localhost:3000](http://localhost:3000) to view the tool directory. Run the local quality checks with the commands below. Playwright runs against the local production build.

Set `NETSCOPE_REPOSITORY_URL` and `NETSCOPE_ISSUE_TRACKER_URL` to public HTTPS links before building if you want the About and Feedback pages to link to those destinations.

```sh
npm run format:check
npm run lint
npm run typecheck
npm run test
npm run build
npx playwright install chromium
npm run test:e2e
```

## License

MIT is planned for the first public release. The license text will be included before publication.
