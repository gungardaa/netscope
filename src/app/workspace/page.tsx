import type { Metadata } from "next";
import { WorkspaceSettings } from "@/components/workspace-settings";

export const metadata: Metadata = { title: "Workspace" };

export default function WorkspacePage() {
  return (
    <article className="personal-workspace">
      <div className="page-head">
        <h1>Workspace</h1>
        <p>
          Manage the theme, favorites, and saved summaries for this browser.
        </p>
      </div>
      <WorkspaceSettings />
    </article>
  );
}
