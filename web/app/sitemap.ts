import type { MetadataRoute } from "next";
import { flatten } from "@/lib/site";

export const dynamic = "force-static";
export default function sitemap(): MetadataRoute.Sitemap {
  return flatten().filter((p) => !p.separate).map((p) => ({ url: `https://safety.archymedes.xyz${p.href}`, lastModified: "2026-12-14", priority: p.href === "/" ? 1 : p.trail.length === 1 ? 0.8 : 0.6 }));
}
