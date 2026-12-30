import { repositoryUrl } from "@/lib/project-links";
import type { Metadata } from "next";
export const metadata: Metadata = { title: "About" };
export default function About() {
  return (
    <article className="reading">
      <div className="page-head">
        <h1>About NetScope</h1>
        <p>
          A free toolkit for understanding networks and inspecting technical
          data.
        </p>
      </div>
      <section>
        <h2>The directory</h2>
        <p>
          Browse tools for network diagnostics, defensive checks, and developer
          tasks as they become available. Each tool describes its inputs, how it
          works, and what its results can establish.
        </p>
      </section>
      <section>
        <h2>Measurement limits</h2>
        <p>
          A result describes the data available at the time of a check. Its
          source and observation point matter when comparing results from
          different networks.
        </p>
      </section>
      <section>
        <h2>Data sources</h2>
        <p>
          DNS answers come from Cloudflare and Google Public DNS. IANA publishes
          the address and registration service registries. Verisign and ARIN
          supply the supported registration records.
        </p>
        <p>
          Advisory lookups use OSV and the NIST National Vulnerability Database.
          CISA KEV and FIRST EPSS supply evidence for the prioritization lookup.
        </p>
        <p>
          This product uses data from the NVD API but is not endorsed or
          certified by the NVD.
        </p>
      </section>
      <section>
        <h2>Built with</h2>
        <p>
          NetScope uses Next.js and React, the Geist typeface, and Lucide icons.
        </p>
        <p>
          NetScope uses the MIT License. Third-party packages, fonts, and data
          retain their own license terms.
        </p>
        {repositoryUrl && (
          <a className="text-link" href={repositoryUrl}>
            Source repository
          </a>
        )}
      </section>
    </article>
  );
}
