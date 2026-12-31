import type { Metadata } from "next";
import { AppShell } from "@/components/app-shell";
import { catalogItems } from "@/lib/tools/catalog";
import { toolRegistry } from "@/lib/tools/catalog-entries";
import type { ReactNode } from "react";
import { GeistSans } from "geist/font/sans";
import { GeistMono } from "geist/font/mono";
import { siteOrigin } from "@/lib/project-links";
import "./globals.css";

export const metadata: Metadata = {
  metadataBase: new URL(siteOrigin),
  title: {
    default: "NetScope",
    template: "%s | NetScope",
  },
  description: "A web toolkit for network diagnostics and developer utilities.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html
      suppressHydrationWarning
      lang="en"
      className={`${GeistSans.variable} ${GeistMono.variable}`}
    >
      <head>
        <script
          dangerouslySetInnerHTML={{
            __html: `try { const t=localStorage.getItem("netscope-theme"); if(t==="dark"||t==="light")document.documentElement.dataset.theme=t; } catch {}`,
          }}
        />
      </head>
      <body className="min-h-dvh bg-background font-sans text-sm text-foreground antialiased">
        <AppShell items={catalogItems(toolRegistry)}>{children}</AppShell>
      </body>
    </html>
  );
}
