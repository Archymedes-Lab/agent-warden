/**
 * The site map: one tree drives the sidebar, breadcrumbs, command search,
 * footer and sitemap.xml, so they can never disagree.
 */
import { FRAMEWORKS, RESEARCH } from "./content";

export type IconName = "home" | "flask" | "grid" | "tool" | "compass" | "info" | "check" | "eye" | "chart" | "shield" | "layers" | "nodes" | "lock";

export interface NavItem {
  href: string;
  title: string;
  /** Short line for search results and index cards. */
  blurb?: string;
  icon?: IconName;
  children?: NavItem[];
  /** Served by its own Worker on this domain, so it needs a full page load and is not in this export. */
  separate?: boolean;
}

export const TOOLS: (NavItem & { id: string; framework: string })[] = [
  { id: "proof", href: "/tools/proof/", title: "Proof checker", framework: "Proof-Carrying Actions", icon: "check", blurb: "Check a proof's four obligations before an action may run." },
  { id: "forensics", href: "/tools/forensics/", title: "Provenance forensics", framework: "Provenance Forensics", icon: "eye", blurb: "Diff an agent's report against the runtime record: hidden, phantom, misreported." },
  { id: "safetycase", href: "/tools/safetycase/", title: "Runtime safety case", framework: "Runtime Agent Safety Case", icon: "shield", blurb: "Regenerate a safety case from an audit log; one tampered line undermines it." },
  { id: "halflife", href: "/tools/halflife/", title: "Constraint half-life", framework: "Constraint Half-Life", icon: "chart", blurb: "Fit how fast a constraint decays per hop, with a confidence interval." },
  { id: "boundaries", href: "/tools/boundaries/", title: "Boundaries & OIL", framework: "Five Trust Boundaries · OIL", icon: "layers", blurb: "Score your weakest trust boundary and your oversight integrity level." },
];

export const NAV: NavItem[] = [
  { href: "/", title: "Overview", icon: "home", blurb: "The Verifiable Agency agenda at a glance." },
  { href: "/benchmark/", title: "Benchmark", icon: "chart", blurb: "Does a revoked or stopped approval still control what an agent does, including queued, resumed and delegated work? Pre-registered results." },
  { href: "/reports/", title: "Reports", icon: "layers", blurb: "Research report, Proof-Carrying Actions v0.1 spec, verification dossier and funding brief (PDF)." },
  { href: "/agent-warden/", title: "Agent Warden", icon: "shield", blurb: "Download agent-warden v0.2.0, install the CLI and review task authorization and verified outcomes." },
  {
    href: "/research/", title: "Research", icon: "flask", blurb: "Three programmes and the ranking of fourteen directions.",
    children: RESEARCH.map((w) => ({ href: `/research/${w.id}/`, title: w.title, blurb: w.oneLine })),
  },
  {
    href: "/frameworks/", title: "Frameworks", icon: "grid", blurb: "Five frameworks for deploying agents safely.",
    children: FRAMEWORKS.map((w) => ({ href: `/frameworks/${w.id}/`, title: w.title, blurb: w.oneLine })),
  },
  { href: "/tools/", title: "Tools", icon: "tool", blurb: "Working instruments that run in your browser.", children: TOOLS.map(({ href, title, blurb }) => ({ href, title, blurb })) },
  { href: "/shadows/", title: "Shadows of Intelligence", icon: "nodes", separate: true, blurb: "Draft, synthetic scenarios as a 3D model: change an assumption or safeguard and see which outcomes it reaches." },
  { href: "/method/", title: "Method", icon: "compass", blurb: "How Orion and cdm chose the agenda, with caveats." },
  { href: "/about/", title: "About", icon: "info", blurb: "The lab, its principles and how to contribute." },
];

export const GITHUB = "https://github.com/Archymedes-Lab/agent-warden";

/** Every page, depth-first. */
export function flatten(items: readonly NavItem[] = NAV, parents: NavItem[] = []): (NavItem & { trail: NavItem[] })[] {
  return items.flatMap((i) => [{ ...i, trail: [...parents, i] }, ...flatten(i.children ?? [], [...parents, i])]);
}

const norm = (p: string) => (p.endsWith("/") ? p : `${p}/`);

/** Overview first, then the trail to the page. Unknown paths get Overview only. */
export function breadcrumbs(path: string): NavItem[] {
  const home = NAV[0]!;
  if (norm(path) === "/") return [home];
  const hit = flatten().find((p) => p.href === norm(path));
  return hit ? [home, ...hit.trail] : [home];
}

/** Is `href` the current page or an ancestor of it? */
export function isActive(href: string, path: string): boolean {
  const p = norm(path);
  return href === "/" ? p === "/" : p.startsWith(href);
}

/** Case-insensitive search over titles and blurbs; title matches rank first. */
export function search(q: string, limit = 8) {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  const pages = flatten();
  if (!words.length) return pages.slice(0, limit);
  return pages
    .map((p) => {
      const t = p.title.toLowerCase(), b = (p.blurb ?? "").toLowerCase(), s = p.trail.map((x) => x.title).join(" ").toLowerCase();
      if (!words.every((w) => t.includes(w) || b.includes(w) || s.includes(w))) return null;
      return { p, score: words.reduce((n, w) => n + (t.startsWith(w) ? 4 : t.includes(w) ? 2 : 0), 0) };
    })
    .filter((x): x is NonNullable<typeof x> => !!x)
    .sort((a, b) => b.score - a.score || a.p.title.localeCompare(b.p.title))
    .slice(0, limit)
    .map((x) => x.p);
}
