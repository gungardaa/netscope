import {
  Activity,
  Braces,
  Globe,
  Network,
  ScanLine,
  ShieldCheck,
} from "lucide-react";
import type { Category } from "@/lib/tools/catalog";
export const categoryIcons = {
  network: Activity,
  dns: Globe,
  security: ShieldCheck,
  analysis: ScanLine,
  ip: Network,
  utilities: Braces,
} satisfies Record<Category, typeof Activity>;
