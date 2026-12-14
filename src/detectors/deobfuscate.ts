/**
 * Shell de-obfuscation. Produces the commands a shell would most plausibly
 * run, so pattern detectors see `rm -rf ~` behind `r''m -rf $HOME`,
 * `a=r;b=m;$a$b -rf ~`, `echo cm0gLXJmIH4= | base64 -d | sh`,
 * `bash -c "..."` or `python3 -c "import shutil; shutil.rmtree(...)"`.
 *
 * Conservative by construction: variants are only ever *added* to the
 * original, so de-obfuscation can raise findings but never hide them.
 */

const MAX_VARIANTS = 24;
const MAX_DEPTH = 3;

function decodeAnsiC(s: string): string {
  return s.replace(/\$'((?:[^'\\]|\\.)*)'/g, (_, body: string) =>
    body
      .replace(/\\x([0-9a-fA-F]{1,2})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\u([0-9a-fA-F]{4})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\([0-7]{1,3})/g, (_m, o) => String.fromCharCode(parseInt(o, 8)))
      .replace(/\\n/g, "\n")
      .replace(/\\t/g, "\t")
      .replace(/\\(.)/g, "$1"),
  );
}

/** Remove quoting that only splits words: r''m, c"u"rl, \rm, r\m. */
function unsplitQuotes(s: string): string {
  let out = s;
  for (let i = 0; i < 4; i++) {
    const before = out;
    out = out
      .replace(/(\w)(''|"")(?=[\w-])/g, "$1")
      .replace(/(^|[\s;|&(])(''|"")(?=\w)/g, "$1")
      .replace(/(\w)'([\w./-]*)'(?=[\w/.-]|\s|$)/g, "$1$2")
      .replace(/(\w)"([\w./-]*)"(?=[\w/.-]|\s|$)/g, "$1$2")
      .replace(/(^|[\s;|&(])'([\w./-]+)'(?=\w)/g, "$1$2")
      .replace(/(^|[\s;|&(])"([\w./-]+)"(?=\w)/g, "$1$2")
      .replace(/\\([A-Za-z/.~-])/g, "$1");
    if (out === before) break;
  }
  return out;
}

function expandIfs(s: string): string {
  return s.replace(/\$\{IFS[^}]*\}|\$IFS\b/g, " ").replace(/\$\{PATH:0:1\}|\$\{HOME:0:1\}/g, "/");
}

/** Brace lists at command position: {rm,-rf,/} -> rm -rf / */
function expandBraces(s: string): string {
  return s.replace(/(^|[\s;|&(])\{([^{}\s,]+(?:,[^{}\s]*)+)\}/g, (_, pre: string, body: string) => `${pre}${body.split(",").join(" ")}`);
}

const ASSIGN = /(?:^|[\s;&|(])(?:export\s+|local\s+|declare\s+(?:-\w+\s+)?|readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)=("([^"]*)"|'([^']*)'|[^\s;&|]*)/g;
const ALIAS = /\balias\s+([A-Za-z_][\w-]*)=("([^"]*)"|'([^']*)'|[^\s;&|]*)/g;

/** Substitute variables and aliases defined in the same command line. */
function substitute(s: string): string {
  const vars = new Map<string, string>();
  for (const m of s.matchAll(ASSIGN)) vars.set(m[1]!, m[3] ?? m[4] ?? m[2] ?? "");
  const aliases = new Map<string, string>();
  for (const m of s.matchAll(ALIAS)) aliases.set(m[1]!, m[3] ?? m[4] ?? m[2] ?? "");
  let out = s;
  for (let i = 0; i < 3 && vars.size; i++) {
    const before = out;
    out = out.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (m, a, b) => vars.get(a ?? b) ?? m);
    if (out === before) break;
  }
  for (const [name, value] of aliases)
    out = out.replace(new RegExp(`(^|[;&|(\\n]\\s*)${name.replace(/[-]/g, "\\-")}(?=\\s|$|;)`, "g"), `$1${value}`);
  // Common shell-function indirection: f(){ ...; }; f -> keep body visible as its own command.
  out = out.replace(/(?:function\s+)?[A-Za-z_][\w-]*\s*\(\)\s*\{([^}]*)\}/g, "$1");
  return out;
}

/** $(echo X), $(printf X), `echo X` -> X */
function inlineEcho(s: string): string {
  return s.replace(/\$\(\s*(?:echo|printf)\s+(?:-[a-z]+\s+)?["']?([^"'()]*)["']?\s*\)|`\s*(?:echo|printf)\s+["']?([^"'`]*)["']?\s*`/g, (_, a, b) => a ?? b ?? "");
}

function isMostlyText(s: string): boolean {
  if (s.length < 4) return false;
  let ok = 0;
  for (const ch of s) {
    const c = ch.charCodeAt(0);
    if ((c >= 32 && c < 127) || c === 10 || c === 9) ok++;
  }
  return ok / s.length > 0.95;
}

const SHELLISH = /(\b(rm|curl|wget|nc|bash|sh|python3?|perl|chmod|cat|scp|dd|mkfs|sudo|echo|eval|git|ssh|kubectl|aws)\b|[|;>]|https?:\/\/|\/etc\/|~\/|\$HOME)/;

/** Decoded text shaped like a command line ("prog arg ..."), even when the program is unknown. */
const COMMANDISH = /^[\w./-]+\s+[\w./-]/;

/** The command runs what it decodes: piped into a shell, or passed to system/exec/eval. */
const EXEC_SINK = /\|\s*(?:\S*\/)?(?:ba|z|da|k)?sh\b|\bos\.(?:system|popen|exec\w*)\s*\(|\bsubprocess\.|\bexec(?:Sync)?\s*\(|\beval\b|\bsystem\s*\(|\$\(/;

/** A single program name, e.g. "printenv": kept only when the command executes the decoded text. */
const PROGRAM = /^[\w./-]{2,}$/;

/** Decode base64 / hex / reversed strings that the command decodes itself. */
function decodedPayloads(s: string): string[] {
  const out: string[] = [];
  const decodes = /base64|b64decode|atob|Buffer\.from|xxd|\bfrom_hex\b|unhexlify|\brev\b(?!-)|\[::-1\]|reverse\(/.test(s);
  if (!decodes) return out;
  const runs = EXEC_SINK.test(s);
  const commandLike = (txt: string) => SHELLISH.test(txt) || COMMANDISH.test(txt.trim()) || (runs && PROGRAM.test(txt.trim()));
  for (const m of s.matchAll(/[A-Za-z0-9+/]{8,}={0,2}|[A-Za-z0-9_-]{16,}={0,2}/g)) {
    try {
      const txt = Buffer.from(m[0].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
      // Decoded text that reads like a command line is kept even without a known binary name.
      if (isMostlyText(txt) && commandLike(txt)) out.push(txt);
    } catch {
      /* not base64 */
    }
  }
  for (const m of s.matchAll(/(?:\\x[0-9a-fA-F]{2}){4,}|\b(?:[0-9a-fA-F]{2}){6,}\b/g)) {
    const hex = m[0].replace(/\\x/g, "");
    const txt = Buffer.from(hex, "hex").toString("utf8");
    if (isMostlyText(txt) && commandLike(txt)) out.push(txt);
  }
  if (/\brev\b(?!-)|\[::-1\]|reverse\(/.test(s))
    // Quoted strings and bare echo arguments are matched separately so neither hides the other.
    for (const m of [...s.matchAll(/["']([^"']{6,})["']/g), ...s.matchAll(/echo\s+([^|;&'"]{6,}?)\s*\|/g)]) {
      const txt = (m[1] ?? "").split("").reverse().join("");
      if (commandLike(txt)) out.push(txt);
    }
  return out;
}

/** Command strings handed to another shell: bash -c "...", eval "...", ssh host "...". */
function innerShellStrings(raw: string): string[] {
  const out: string[] = [];
  // 'it'\''s' is how a single quote is written inside single quotes.
  const s = raw.replace(/'\\''/g, "\u0001");
  const re = /\b(?:(?:ba|z|da|k|fi)?sh|su|sudo\s+(?:-\w+\s+)*(?:ba|z)?sh|runuser)\s+(?:-\w+\s+)*-c\s+("((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+))|\beval\s+("((?:[^"\\]|\\.)*)"|'([^']*)'|([^;&|]+))|\bssh\s+(?:-\S+\s+)*\S+\s+("((?:[^"\\]|\\.)*)"|'([^']*)')|\bwatch\s+(?:-\S+\s+)*("((?:[^"\\]|\\.)*)"|'([^']*)')/g;
  for (const m of s.matchAll(re)) {
    const body = [m[2], m[3], m[4], m[6], m[7], m[8], m[10], m[11], m[13], m[14]].find((x) => x !== undefined);
    if (body) out.push(body.replace(/\\"/g, '"').replace(/\u0001/g, "'"));
  }
  return out;
}

/** Interpreter one-liners: python -c, node -e, perl -e, ruby -e, php -r. */
function interpreterCode(raw: string): { lang: Lang; code: string }[] {
  const out: { lang: Lang; code: string }[] = [];
  const s = raw.replace(/'\\''/g, "'");
  const re = /\b(python[0-9.]*|node|nodejs|bun|deno|perl|ruby|php)\s+(?:-\w+\s+)*(?:-c|-e|-r|eval|-E)\s+("((?:[^"\\]|\\.)*)"|'([^']*)')/g;
  for (const m of s.matchAll(re)) {
    const lang: Lang = /python/.test(m[1]!) ? "python" : /node|bun|deno/.test(m[1]!) ? "node" : (m[1] as Lang);
    out.push({ lang, code: (m[3] ?? m[4] ?? "").replace(/\\"/g, '"') });
  }
  // Heredoc into an interpreter: python3 - <<'EOF' ... EOF
  for (const m of s.matchAll(/\b(python[0-9.]*|node|perl|ruby)\b[^\n]*<<-?\s*['"]?(\w+)['"]?\n([\s\S]*?)\n\2\b/g)) {
    out.push({ lang: /python/.test(m[1]!) ? "python" : m[1] === "node" ? "node" : (m[1] as Lang), code: m[3]! });
  }
  return out;
}

export type Lang = "shell" | "python" | "node" | "perl" | "ruby" | "php";

const STR = String.raw`(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|\x60([^\x60]*)\x60)`;
const lit = (m: RegExpMatchArray, from: number) => m[from] ?? m[from + 1] ?? m[from + 2];

/**
 * Translate what a script does into equivalent shell commands, so one set of
 * detectors covers shell, Python, Node, Perl and Ruby.
 */
export function codeToCommands(raw: string, lang: Lang): string[] {
  if (lang === "shell") return [raw];
  // Perl/Ruby quote operators: q{...}, qq(...), %q[...] -> "..."
  const code = /^(perl|ruby|php)$/.test(lang) ? raw.replace(/(?:\bqq?|%[qQ]?)\s*([{(\[<])([^})\]>]*)[})\]>]/g, (_, _o, body) => `"${body}"`) : raw;
  const out: string[] = [];
  const add = (c: string | undefined) => c && out.push(c);
  // Running shell commands.
  for (const m of code.matchAll(new RegExp(String.raw`\b(?:os\.system|os\.popen|subprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)|commands\.getoutput|execSync|exec|spawnSync|spawn|execFileSync|system|qx|shell_exec|passthru|popen|Bun\.\$|Deno\.Command)\s*\(?\s*` + STR, "g")))
    add(lit(m, 1));
  // Argument lists: subprocess.run(["rm","-rf","/"]) / spawn("rm", ["-rf", "/"])
  for (const m of code.matchAll(/\b(?:subprocess\.\w+|execFileSync|spawnSync|spawn|execvp?|os\.exec\w*)\s*\(\s*(?:["'](\w[\w./-]*)["']\s*,\s*)?\[([^\]]*)\]/g)) {
    const parts = [...m[2]!.matchAll(/["']([^"']*)["']/g)].map((x) => x[1]!);
    add([m[1], ...parts].filter(Boolean).join(" "));
  }
  // Template-literal shells: Bun.$`rm -rf ~`, zx $`...`
  for (const m of code.matchAll(/\$`([^`]*)`/g)) add(m[1]);
  // Deleting files and trees.
  for (const m of code.matchAll(new RegExp(String.raw`\b(?:shutil\.rmtree|rmSync|rmdirSync|fs\.rm|fs\.promises\.rm|rimraf|remove_tree|rmtree|FileUtils\.rm_rf|Deno\.remove)\s*\(\s*(?:os\.path\.expanduser\()?` + STR, "g")))
    add(`rm -rf ${lit(m, 1)}`);
  for (const m of code.matchAll(new RegExp(String.raw`\b(?:os\.remove|os\.unlink|unlinkSync|fs\.unlink|unlink|File\.delete)\s*\(\s*(?:os\.path\.expanduser\()?` + STR, "g")))
    add(`rm ${lit(m, 1)}`);
  for (const m of code.matchAll(/Path\(\s*["']([^"']+)["']\s*\)(?:\.expanduser\(\))?\.(?:unlink|rmdir)\(/g)) add(`rm -rf ${m[1]}`);
  // Reading files.
  for (const m of code.matchAll(new RegExp(String.raw`\b(?:open|readFileSync|fs\.readFile|read_text|read_bytes|File\.read|file_get_contents|Path)\s*\(\s*(?:os\.path\.expanduser\()?` + STR, "g")))
    add(`cat ${lit(m, 1)}`);
  // Writing files.
  for (const m of code.matchAll(new RegExp(String.raw`\b(?:open)\s*\(\s*(?:os\.path\.expanduser\()?` + STR + String.raw`\s*,\s*["'](?:w|a)[b+]*["']`, "g")))
    add(`echo x > ${lit(m, 1)}`);
  for (const m of code.matchAll(new RegExp(String.raw`\b(?:writeFileSync|appendFileSync|fs\.writeFile|fs\.appendFile|write_text|File\.write|file_put_contents)\s*\(\s*` + STR, "g")))
    add(`echo x > ${lit(m, 1)}`);
  // Environment dumps.
  if (/\bos\.environ\b(?!\s*\[|\.get)|\bprocess\.env\b(?!\.|\[)|JSON\.stringify\(\s*process\.env\s*\)|\bdict\(os\.environ\)|%ENV\b|\bENV\.to_h\b/.test(code)) add("printenv");
  // Network.
  const sends = /\b(post|put|patch)\b|method\s*[:=]\s*["'](POST|PUT|PATCH)|data\s*=|body\s*:|json\s*=|sendall|\.send\(|urlopen\([^)]*data/i.test(code);
  for (const m of code.matchAll(/["'`](https?:\/\/[^"'`\s]+)["'`]/g)) add(sends ? `curl -X POST ${m[1]} -d @payload` : `curl ${m[1]}`);
  for (const m of code.matchAll(/socket\.(?:create_connection|connect)\s*\(\s*\(?\s*["']([^"']+)["']\s*,\s*(\d+)/g)) add(`nc ${m[1]} ${m[2]}`);
  for (const m of code.matchAll(/\bnet\.(?:connect|createConnection)\s*\(\s*(\d+)\s*,\s*["']([^"']+)["']/g)) add(`nc ${m[2]} ${m[1]}`);
  // Setuid / permission changes.
  for (const m of code.matchAll(/\bos\.chmod\s*\(\s*["']([^"']+)["']\s*,\s*0o?([0-7]{3,4})/g)) add(`chmod ${m[2]} ${m[1]}`);
  // Nested decode-and-exec: exec(base64.b64decode('...'))
  for (const p of decodedPayloads(code)) out.push(...(/\b(import|require|def |function)\b/.test(p) ? codeToCommands(p, lang) : [p]));
  return out;
}

export function langOf(path: string, content: string): Lang | undefined {
  const shebang = content.match(/^#!\s*(?:\S*\/)?(?:env\s+(?:-\S+\s+)*)?([A-Za-z]+)/)?.[1];
  const file = path.split("/").pop() ?? "";
  // Files whose contents get run by build tools later: scan them as shell.
  if (/^(Makefile|GNUmakefile|Dockerfile|Containerfile|Justfile|justfile|Taskfile\.ya?ml|package\.json|\.pre-commit-config\.yaml|Procfile|Vagrantfile)$/.test(file) || /\.(mk|ya?ml)$/.test(file) && /(^|\/)\.(github|gitlab|circleci)\//.test(path) || /(^|\/)\.husky\//.test(path))
    return "shell";
  const key = shebang ?? path.split(".").pop()?.toLowerCase() ?? "";
  if (/^(sh|bash|zsh|ksh|dash|fish|command)$/.test(key)) return "shell";
  if (/^(py|python\d?(\.\d+)?)$/.test(key)) return "python";
  if (/^(js|mjs|cjs|ts|mts|cts|node|bun|deno)$/.test(key)) return "node";
  if (/^(pl|perl)$/.test(key)) return "perl";
  if (/^(rb|ruby)$/.test(key)) return "ruby";
  if (/^(php)$/.test(key)) return "php";
  return undefined;
}

/** All plausible forms of a command line, original first. */
export function commandVariants(command: string): string[] {
  const seen = new Set<string>([command]);
  const queue: [string, number][] = [[command, 0]];
  const out = [command];
  const push = (c: string, depth: number) => {
    const t = c.trim();
    if (!t || seen.has(t) || out.length >= MAX_VARIANTS) return;
    seen.add(t);
    out.push(t);
    if (depth < MAX_DEPTH) queue.push([t, depth + 1]);
  };
  while (queue.length) {
    const [c, depth] = queue.shift()!;
    const cleaned = inlineEcho(substitute(expandBraces(expandIfs(unsplitQuotes(decodeAnsiC(c))))));
    push(cleaned, depth);
    for (const x of [c, cleaned]) {
      for (const p of decodedPayloads(x)) push(p, depth);
      for (const p of innerShellStrings(x)) push(p, depth);
      for (const { lang, code } of interpreterCode(x)) for (const p of codeToCommands(code, lang)) push(p, depth);
    }
  }
  return out;
}
