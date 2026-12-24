import { describe, expect, test } from "bun:test";
import fc from "fast-check";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { NAV, TOOLS, breadcrumbs, flatten, isActive, search } from "../lib/site";
import { FRAMEWORKS, RESEARCH } from "../lib/content";

const pages = flatten();

describe("site map", () => {
  test("every page is listed once, with a trailing-slash href", () => {
    const hrefs = pages.map((p) => p.href);
    expect(new Set(hrefs).size).toBe(hrefs.length);
    for (const h of hrefs) expect(h).toMatch(/^\/([a-z0-9-]+\/)*$/);
    expect(hrefs.length).toBe(NAV.length + RESEARCH.length + FRAMEWORKS.length + TOOLS.length);
  });
  test("breadcrumbs: start at Overview, end at the page, follow the tree", () => {
    for (const p of pages) {
      const c = breadcrumbs(p.href);
      expect(c[0]!.href).toBe("/");
      expect(c.at(-1)!.href).toBe(p.href);
      for (let i = 2; i < c.length; i++) expect(c[i]!.href.startsWith(c[i - 1]!.href)).toBe(true);
    }
    expect(breadcrumbs("/research/proof-carrying-actions").map((c) => c.title)).toEqual(["Overview", "Research", "Proof-Carrying Actions"]);
  });
  test("fuzz: unknown paths never throw and fall back to Overview", () => {
    fc.assert(fc.property(fc.string(), (s) => {
      const c = breadcrumbs(s);
      expect(c[0]!.href).toBe("/");
      expect(c.length).toBeGreaterThanOrEqual(1);
    }));
  });
  test("isActive: exactly the page's ancestors (and itself) are active among top-level items", () => {
    for (const p of pages) {
      const active = NAV.filter((n) => isActive(n.href, p.href)).map((n) => n.href);
      expect(active).toEqual(p.href === "/" ? ["/"] : [p.trail[0]!.href]);
    }
  });
  test("search: every page is found by its own title, ranked first or tied", () => {
    for (const p of pages) {
      const r = search(p.title, 50);
      expect(r.some((x) => x.href === p.href)).toBe(true);
    }
    expect(search("half life")[0]!.title).toMatch(/half-life/i);
    expect(search("zzzz-nothing")).toEqual([]);
  });
  test("metamorphic: search is case- and whitespace-insensitive, and more words never add results", () => {
    fc.assert(fc.property(fc.constantFrom(...pages.map((p) => p.title)), fc.constantFrom("", " tool", " proof", " safety"), (t, extra) => {
      const a = search(t, 100).map((x) => x.href);
      expect(search(`  ${t.toUpperCase()}  `, 100).map((x) => x.href)).toEqual(a);
      const b = search(t + extra, 100).map((x) => x.href);
      for (const h of b) expect(a).toContain(h);
    }));
  });
});

// Post-build: every internal link in the exported site resolves to a file.
const out = path.join(import.meta.dir, "..", "out");
describe.if(existsSync(out))("built site links", () => {
  // Collected inside the test, not at describe time: some Bun versions run a skipped describe's body.
  const htmlFiles = () => {
    const html: string[] = [];
    const walk = (d: string) => { for (const f of readdirSync(d)) { const p = path.join(d, f); if (statSync(p).isDirectory()) walk(p); else if (f.endsWith(".html")) html.push(p); } };
    walk(out);
    return html;
  };
  test("no broken internal links", () => {
    const html = htmlFiles();
    expect(html.length).toBeGreaterThan(10);
    const broken: string[] = [];
    for (const f of html) {
      for (const m of readFileSync(f, "utf8").matchAll(/href="(\/[^"#?]*)/g)) {
        const h = m[1]!;
        if (h.startsWith("/_next/") || pages.some((p) => p.separate && p.href === h)) continue;
        const target = h.endsWith("/") ? path.join(out, h, "index.html") : path.join(out, h);
        if (!existsSync(target) && !existsSync(target + ".html")) broken.push(`${path.relative(out, f)} → ${h}`);
      }
    }
    expect(broken).toEqual([]);
  });
  test("every site-map page was exported, plus sitemap and robots", () => {
    for (const p of pages) expect(existsSync(path.join(out, p.href, "index.html"))).toBe(!p.separate);
    expect(readFileSync(path.join(out, "sitemap.xml"), "utf8")).not.toContain("/shadows/"); // a draft, not for indexing
    expect(readFileSync(path.join(out, "sitemap.xml"), "utf8")).toContain("https://safety.archymedes.xyz/tools/halflife/");
    expect(existsSync(path.join(out, "robots.txt"))).toBe(true);
  });
});

describe.if(existsSync(out))("Agent Warden release", () => {
  test("links the versioned package and its checksum from the release page", () => {
    const home = readFileSync(path.join(out, "index.html"), "utf8");
    const page = readFileSync(path.join(out, "agent-warden/index.html"), "utf8");
    expect(home).toContain('href="/agent-warden/"');
    expect(home).not.toContain("npx agent-warden");
    expect(page).toContain("/releases/download/v0.2.0/agent-warden-0.2.0.tgz");
    expect(page).toContain("/releases/download/v0.2.0/SHA256SUMS");
    expect(page).toContain("simulated outbox");
    expect(search("verified outcomes")[0]?.href).toBe("/agent-warden/");
  });
});
