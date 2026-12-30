import type { Metadata } from "next";
import Link from "next/link";
export const metadata: Metadata = { title: "Privacy" };
export default function Privacy() {
  return (
    <article className="reading">
      <div className="page-head">
        <h1>Privacy</h1>
        <p>Where your settings and tool inputs are processed.</p>
      </div>
      <section>
        <h2>Browser settings</h2>
        <p>
          The theme and favorites are stored in this browser. Workspace lets you
          reset your theme or remove favorites.
        </p>
        <p>
          You can opt in to save limited summaries from eligible tools. Raw
          inputs, passwords, tokens, IP addresses, logs, and uploaded files stay
          out of saved history. Report notes stay open in the current page and
          are included when you export the report.
        </p>
        <Link className="text-link" href="/workspace">
          Manage browser data
        </Link>
      </section>
      <section>
        <h2>Local tools</h2>
        <p>
          Tools labeled “Runs in your browser” process input on your device.
          Files and text selected for local analysis stay in the browser.
        </p>
      </section>
      <section>
        <h2>Online checks</h2>
        <p>
          DNS tools send the DNS question to the selected public resolver
          through NetScope. RDAP sends the domain or public IP to the matching
          registry. On Vercel, Public IP Information displays the address
          observed for the connection after you request it.
        </p>
        <p>
          Connection Diagnostics sends a request to NetScope. Traceroute
          Visualizer reads imported reports in the browser.
        </p>
        <p>
          Security lookups share public DNS questions, exact package
          coordinates, or CVE IDs with the named source. An imported npm
          lockfile stays in the browser. Only the package you select and run is
          sent to OSV.
        </p>
      </section>
    </article>
  );
}
