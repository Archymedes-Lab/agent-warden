const cache = new Map<string, RegExp>();

/**
 * Glob to RegExp. `*` matches within one path segment, `**` across segments,
 * `?` one character. Matching is case-insensitive: tool names, hosts and
 * paths on common filesystems are compared loosely on purpose.
 */
export function globToRegExp(glob: string): RegExp {
  const hit = cache.get(glob);
  if (hit) return hit;
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]!;
    if (c === "*") {
      if (glob[i + 1] === "*") {
        i++;
        if (glob[i + 1] === "/") {
          i++;
          re += "(?:.*/)?";
        } else re += ".*";
      } else re += "[^/]*";
    } else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  const out = new RegExp(`^${re}$`, "i");
  cache.set(glob, out);
  return out;
}

export function matchGlob(globs: string | string[] | undefined, value: string): boolean {
  if (globs === undefined) return false;
  const list = Array.isArray(globs) ? globs : [globs];
  return list.some((g) => globToRegExp(g).test(value));
}
