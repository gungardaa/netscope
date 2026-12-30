import { issueTrackerUrl } from "@/lib/project-links";
import type { Metadata } from "next";
export const metadata: Metadata = { title: "Feedback" };
export default function Feedback() {
  return (
    <article className="reading">
      <div className="page-head">
        <h1>Feedback</h1>
        <p>Report a problem or suggest a change to NetScope.</p>
      </div>
      <section>
        <h2>Issue tracker</h2>
        {issueTrackerUrl ? (
          <a className="text-link" href={issueTrackerUrl}>
            Open issue tracker
          </a>
        ) : (
          <p>The public issue tracker is not available yet.</p>
        )}
      </section>
      <section>
        <h2>Reporting a problem</h2>
        <p>
          Include the tool name, what you expected, and what happened. Use a
          small example with invented values. Leave out private addresses,
          credentials, tokens, and raw logs.
        </p>
      </section>
    </article>
  );
}
