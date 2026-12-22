import type { Json } from "./canon.ts";

export interface SbomSummary { format: string; components: number }

/** Accept CycloneDX JSON or SPDX JSON and say what is in it. */
export function readSbom(text: string): SbomSummary {
  const d = JSON.parse(text) as Record<string, unknown>;
  if (d?.bomFormat === "CycloneDX" && typeof d.specVersion === "string")
    return { format: `CycloneDX ${d.specVersion}`, components: Array.isArray(d.components) ? d.components.length : 0 };
  if (typeof d?.spdxVersion === "string" && Array.isArray(d.packages)) return { format: d.spdxVersion, components: d.packages.length };
  throw new TypeError("not a CycloneDX or SPDX JSON document");
}

/** bun.lock is JSON with trailing commas. Drop them, but never inside a string. */
function parseJsonc(text: string): unknown {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '"') {
      const start = i++;
      while (i < text.length && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
      out += text.slice(start, i + 1);
    } else if (c === "," && /^\s*[}\]]/.test(text.slice(i + 1, i + 200))) continue;
    else out += c;
  }
  return JSON.parse(out);
}

const purl = (name: string, version: string) => `pkg:npm/${name.startsWith("@") ? `%40${name.slice(1)}` : name}@${encodeURIComponent(version)}`;

function component(name: string, version: string, integrity: unknown): Json {
  const m = typeof integrity === "string" ? /^sha512-([A-Za-z0-9+/=]+)$/.exec(integrity) : null;
  return {
    type: "library", name, version, purl: purl(name, version), "bom-ref": purl(name, version),
    ...(m ? { hashes: [{ alg: "SHA-512", content: Buffer.from(m[1]!, "base64").toString("hex") }] } : {}),
  };
}

/** CycloneDX 1.6 from a bun.lock or package-lock.json (v2/v3). No timestamp, so the same lockfile gives the same bytes. */
export function sbomFromLockfile(lock: string, root: { name: string; version: string }): string {
  const d = parseJsonc(lock) as { packages?: Record<string, unknown>; lockfileVersion?: number };
  if (!d.packages) throw new TypeError("lockfile has no packages section (bun.lock or package-lock.json v2+ needed)");
  const found = new Map<string, Json>();
  for (const [key, value] of Object.entries(d.packages)) {
    if (Array.isArray(value)) {
      const spec = String(value[0]);
      const at = spec.lastIndexOf("@");
      const version = spec.slice(at + 1);
      if (at < 1 || version.startsWith("workspace:")) continue;
      found.set(spec, component(spec.slice(0, at), version, value.at(-1)));
    } else if (key.includes("node_modules/")) {
      const p = value as { version?: string; integrity?: string; name?: string; link?: boolean };
      if (p.link || !p.version) continue;
      const name = p.name ?? key.slice(key.lastIndexOf("node_modules/") + 13);
      found.set(`${name}@${p.version}`, component(name, p.version, p.integrity));
    }
  }
  const components = [...found].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, c]) => c);
  return JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", version: 1, metadata: { component: { type: "application", ...root } }, components }, null, 2) + "\n";
}
