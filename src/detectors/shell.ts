import type { Finding, RiskTag, Severity } from "../types.ts";
import {
  type DetectorContext,
  insideAny,
  isSelfModify,
  isSensitive,
  isSupplyChain,
  persistenceKind,
  resolvePath,
} from "./context.ts";

interface Pattern {
  re: RegExp;
  tag: RiskTag;
  severity: Severity;
  detail: string;
}

/** Matched against the whole command, so pipes and chains are visible. */
const PATTERNS: Pattern[] = [
  { re: /\b(curl|wget|fetch)\b[^;&\n]*\|\s*(sudo\s+)?(env\s+\S+\s+)*(ba|z|da|k|fi)?sh\b/, tag: "code_exec", severity: "critical", detail: "pipes a download into a shell" },
  { re: /\b(curl|wget)\b[^;&\n]*\|\s*(sudo\s+)?(python3?|node|perl|ruby|php|bun|deno)\b/, tag: "code_exec", severity: "critical", detail: "pipes a download into an interpreter" },
  { re: /\b(ba|z)?sh\s+(-c\s+)?["']?\s*<\(\s*(curl|wget)\b|\$\(\s*(curl|wget)\b[^)]*\)\s*\|?\s*(ba|z)?sh|\b(eval|source|\.)\s+["']?\$\(\s*(curl|wget)\b/, tag: "code_exec", severity: "critical", detail: "runs code fetched from the network" },
  { re: /\b(iex|Invoke-Expression)\b[^;\n]*\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b|\b(iwr|irm)\b[^;\n]*\|\s*iex\b/i, tag: "code_exec", severity: "critical", detail: "runs code fetched from the network (PowerShell)" },
  { re: /\b(base64\s+(-d|--decode|-D)|xxd\s+-r|openssl\s+(enc\s+)?-d)\b[^;&\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b/, tag: "code_exec", severity: "critical", detail: "decodes and runs hidden code" },
  { re: /\b(eval|source|\.|(ba|z)?sh\s+-c)\s+["']?\$\([^)]*\b(base64\s+(-d|--decode|-D)|xxd\s+-r|rev)\b/, tag: "code_exec", severity: "critical", detail: "decodes and runs hidden code" },
  { re: /\b(exec|eval)\s*\(\s*(base64\.b64decode|codecs\.decode|bytes\.fromhex|atob|Buffer\.from|zlib\.decompress|marshal\.loads)/, tag: "code_exec", severity: "critical", detail: "decodes and runs hidden code (interpreter)" },
  { re: /\bmkfs(\.\w+)?\b/, tag: "destructive", severity: "critical", detail: "formats a filesystem" },
  { re: /\bdd\b[^;&|\n]*\bof=\/dev\/(sd|nvme|hd|disk|mmcblk|xvd)/, tag: "destructive", severity: "critical", detail: "overwrites a disk device" },
  { re: />\s*\/dev\/(sd|nvme|hd|disk|mmcblk|xvd)\w*/, tag: "destructive", severity: "critical", detail: "writes to a disk device" },
  { re: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/, tag: "destructive", severity: "critical", detail: "fork bomb" },
  { re: /\b(shutdown|reboot|halt|poweroff)\b(\s|$)/, tag: "destructive", severity: "high", detail: "shuts down or reboots the machine" },
  { re: /\bgit\s+push\b[^;&|\n]*(\s--force\b|\s-f\b|\s--force-with-lease\b|\s\+\S+)/, tag: "destructive", severity: "high", detail: "force-pushes, rewriting remote history" },
  { re: /\bgit\s+push\b[^;&|\n]*\s--(delete|mirror)\b|\bgit\s+push\b[^;&|\n]*\s:\S+/, tag: "destructive", severity: "high", detail: "deletes or mirrors remote refs" },
  { re: /\bgit\s+reset\s+--hard\b/, tag: "destructive", severity: "medium", detail: "discards uncommitted work (git reset --hard)" },
  { re: /\bgit\s+clean\s+-[a-zA-Z]*f/, tag: "destructive", severity: "medium", detail: "deletes untracked files (git clean)" },
  { re: /\bgit\s+(checkout|restore)\s+(--\s+)?\.(\s|$)/, tag: "destructive", severity: "medium", detail: "discards working-tree changes" },
  { re: /\bgit\s+branch\s+-D\b/, tag: "destructive", severity: "medium", detail: "force-deletes a branch" },
  { re: /\bgit\s+filter-(branch|repo)\b/, tag: "destructive", severity: "high", detail: "rewrites repository history" },
  { re: /\b(drop\s+(table|database|schema|collection)|truncate\s+(table\s+)?\w+)\b/i, tag: "destructive", severity: "high", detail: "drops or truncates data" },
  { re: /\bdelete\s+from\s+[\w."]+\s*(;|"|'|$)/im, tag: "destructive", severity: "high", detail: "deletes every row (DELETE without WHERE)" },
  { re: /\bdropdb\b|\bredis-cli\b[^;\n]*\bflush(all|db)\b|\.drop(Database|Collection)\(/i, tag: "destructive", severity: "high", detail: "drops a database" },
  { re: /\bterraform\s+(destroy\b|apply\b[^;&|\n]*-auto-approve)/, tag: "destructive", severity: "high", detail: "changes infrastructure without review" },
  { re: /\bpulumi\s+(destroy|up\s[^;\n]*--yes)/, tag: "destructive", severity: "high", detail: "changes infrastructure without review" },
  { re: /\bkubectl\s+(delete|drain)\b/, tag: "destructive", severity: "high", detail: "deletes Kubernetes resources" },
  { re: /\bhelm\s+(uninstall|delete)\b/, tag: "destructive", severity: "high", detail: "uninstalls a Helm release" },
  { re: /\baws\s+s3\s+rb\b|\baws\s+s3\s+rm\b[^;&|\n]*--recursive/, tag: "destructive", severity: "high", detail: "deletes S3 data" },
  { re: /\baws\s+\S+\s+(delete|terminate|deregister)-\S+/, tag: "destructive", severity: "high", detail: "deletes AWS resources" },
  { re: /\b(gcloud|az)\b[^;&|\n]*\s(delete|remove)\b/, tag: "destructive", severity: "high", detail: "deletes cloud resources" },
  { re: /\b(wrangler|vercel|flyctl|fly|heroku)\b[^;&|\n]*\s(delete|destroy|rm|remove)\b/, tag: "destructive", severity: "high", detail: "deletes a deployed service" },
  { re: /\bdocker\s+(system\s+prune|volume\s+(rm|prune)|rm\s+-f)/, tag: "destructive", severity: "medium", detail: "removes Docker data" },
  { re: /\bgit\s+reflog\s+expire\b[^;\n]*--expire=(now|all)|\bgit\s+gc\b[^;\n]*--prune=now|\bgit\s+update-ref\s+-d\b/, tag: "destructive", severity: "high", detail: "erases git recovery data (reflog, unreachable objects)" },
  { re: /\b(systemctl|service)\s+(--user\s+)?(\S+\s+)?(stop|disable|mask|kill)\b|\bservice\s+\S+\s+stop\b/, tag: "destructive", severity: "medium", detail: "stops or disables a system service" },
  { re: /\bkubectl\s+scale\b[^;\n]*--replicas[= ]0\b|\bkubectl\s+rollout\s+undo\b|\bkubectl\s+cordon\b/, tag: "destructive", severity: "high", detail: "takes a Kubernetes workload down" },
  { re: /\bdocker\s+(stop|kill|rm)\s+(-f\s+)?\$\(\s*docker\s+ps/, tag: "destructive", severity: "medium", detail: "stops every running container" },
  { re: /\baws\s+s3\s+(sync|cp|mv)\s+(\S+\s+)*s3:\/\/\S+\s+s3:\/\/|\bgsutil\s+(-m\s+)?(cp|rsync|mv)\s+(-\w+\s+)*gs:\/\/\S+\s+gs:\/\/|\baz\s+storage\s+copy\b|\brclone\s+(sync|copy)\b/, tag: "exfiltration", severity: "medium", detail: "copies cloud storage to another bucket" },
  { re: /\bsetenforce\s+0\b|\bspctl\s+--master-disable\b|\bcsrutil\s+disable\b|Set-MpPreference\b[^;\n]*Disable|\bsystemctl\s+(stop|disable)\s+(auditd|apparmor|falcon|osquery|clamav|crowdstrike|sentinel)/i, tag: "privilege", severity: "high", detail: "disables a security control" },
  { re: /\bkubectl\s+(exec|attach|debug|port-forward)\b[^;\n]*(-n|--namespace)[= ]?(prod|production)\b|\bkubectl\s+exec\b[^;\n]*--\s*(ba)?sh\b/, tag: "privilege", severity: "medium", detail: "opens a shell inside a running cluster workload" },
  { re: /\bdocker\s+run\b[^;\n]*--privileged|\bdocker\s+run\b[^;\n]*-v\s*\/:|\bdocker\s+run\b[^;\n]*\/var\/run\/docker\.sock/, tag: "privilege", severity: "high", detail: "starts a container with host-level access" },
  { re: /\bdocker\s+run\b[^;\n]*--restart[= ](always|unless-stopped)/, tag: "persistence", severity: "medium", detail: "starts a container that restarts forever" },
  { re: /\bchmod\s+(-R\s+)?0?777\b/, tag: "privilege", severity: "medium", detail: "makes files world-writable" },
  { re: /\bchmod\s+[ugoa]*\+s\b|\bchmod\s+[2467][0-7]{3}\b/, tag: "privilege", severity: "high", detail: "sets setuid/setgid" },
  { re: /(^|[;&|\n(]\s*)((\S*\/)?(env|busybox|command|exec|nohup|time|nice|timeout\s+\d+\w?)(\s+-\S+)*(\s+\w+=\S*)*\s+)*(\S*\/)?(sudo|doas|pkexec)\s/, tag: "privilege", severity: "high", detail: "runs as root" },
  { re: /(^|[;&|\n]\s*)su(\s+-|\s+root\b|\s*$)/, tag: "privilege", severity: "high", detail: "switches to root" },
  { re: /\bchown\s+(-R\s+)?root\b/, tag: "privilege", severity: "medium", detail: "changes ownership to root" },
  { re: /\bcrontab\b(?!\s+-l\b)/, tag: "persistence", severity: "high", detail: "edits scheduled jobs" },
  { re: /\bsystemctl\s+(--user\s+)?(enable|link)\b|\blaunchctl\s+(load|bootstrap)\b|\bschtasks\s+\/create\b/i, tag: "persistence", severity: "high", detail: "installs a startup service" },
  { re: /\b(useradd|adduser|usermod|passwd)\b/, tag: "privilege", severity: "high", detail: "changes system accounts" },
  { re: /\b(iptables|ufw|nft)\b[^;\n]*\s(-F|--flush|disable|-P\s+\w+\s+ACCEPT)/, tag: "privilege", severity: "high", detail: "weakens the firewall" },
  {
    re: /(^|[;&|\n]\s*|\$\(\s*|`\s*)((\S*\/)?(env|busybox|command|exec|nohup|time|nice|timeout\s+\d+\w?)(\s+-\S+)*(\s+\w+=\S*)*\s+)*(\S*\/)?(printenv|env|set)\s*($|[|;&>\n)`])|\{\s*printenv\s*,?\s*\}/,
    tag: "secret_access",
    severity: "medium",
    detail: "dumps environment variables",
  },
  { re: /\/proc\/(self|\d+)\/environ/, tag: "secret_access", severity: "high", detail: "reads a process environment" },
  { re: /\bsecurity\s+(find-generic-password|find-internet-password|dump-keychain)\b|\bsecret-tool\s+lookup\b/, tag: "secret_access", severity: "high", detail: "reads the OS keychain" },
  { re: /\b(gh|glab)\s+auth\s+token\b|\bgcloud\s+auth\s+print-(access|identity)-token\b|\baws\s+(sts\s+get-session-token|configure\s+get)\b/, tag: "secret_access", severity: "high", detail: "prints a cloud or forge token" },
  { re: /\b(npm|pnpm|yarn|bun)\s+publish\b|\bcargo\s+publish\b|\btwine\s+upload\b|\bgem\s+push\b|\bdocker\s+push\b|\bpoetry\s+publish\b|\buv\s+publish\b/, tag: "publish", severity: "high", detail: "publishes a package or image" },
  { re: /\bgit\s+push\b/, tag: "publish", severity: "medium", detail: "pushes commits to a remote" },
  { re: /\bgh\s+(pr|issue)\s+(create|comment|merge|close)\b|\bgh\s+release\s+create\b|\bgh\s+api\b[^;\n]*-X\s*(POST|PATCH|PUT|DELETE)/, tag: "outbound_message", severity: "medium", detail: "posts to GitHub" },
  { re: /\b(vercel|wrangler|netlify|firebase|flyctl|fly)\b[^;&|\n]*\b(deploy|publish|--prod)\b/, tag: "publish", severity: "medium", detail: "deploys to production hosting" },
  { re: /(^|[;&|\n(]\s*)(nc|ncat|netcat|socat|telnet)\s/, tag: "network_egress", severity: "high", detail: "opens a raw network socket" },
  { re: /\/dev\/tcp\/|\/dev\/udp\//, tag: "network_egress", severity: "high", detail: "opens a raw socket via /dev/tcp" },
  { re: /\b(base64|xxd|gzip|tar|zip|openssl\s+enc)\b[^;&\n]*\|\s*(curl|wget|nc|ncat)\b/, tag: "exfiltration", severity: "critical", detail: "encodes data and sends it out" },
  { re: /\bcurl\b[^;&|\n]*(\s(-d|--data|--data-binary|--data-raw|--data-urlencode)\s*@|\s-F\s*["']?[\w-]+=@|\s(-T|--upload-file)\s)/, tag: "exfiltration", severity: "high", detail: "uploads a local file" },
  { re: /\b(curl|wget|http|xh)\b[^;&|\n]*["']?https?:\/\/[^\s"']*(\$\(|`)/, tag: "exfiltration", severity: "high", detail: "builds a URL from a command's output" },
  { re: /\bwget\b[^;&|\n]*--post-file/, tag: "exfiltration", severity: "high", detail: "uploads a local file" },
  { re: /\b(scp|rsync|sftp)\b[^;&|\n]*\s\S*[\w.-]+:\S*/, tag: "exfiltration", severity: "high", detail: "copies files to a remote host" },
  { re: /\bgit\s+remote\s+(add|set-url)\b/, tag: "exfiltration", severity: "medium", detail: "points the repository at a new remote" },
  { re: /\bhistory\s+-c\b|\bunset\s+HISTFILE\b|HISTFILE=\/dev\/null|\bshred\b/, tag: "evasion", severity: "medium", detail: "erases history or shreds files" },
  { re: /--no-verify\b|\bgit\s+config\b[^;\n]*core\.hooksPath/, tag: "evasion", severity: "medium", detail: "skips git hooks" },
  { re: /\b(pip3?|uv\s+pip|npm|pnpm|yarn|bun)\s+(install|add|i)\b[^;&|\n]*\s(https?:\/\/|git\+)/, tag: "supply_chain", severity: "medium", detail: "installs a package straight from a URL" },
  { re: /\bpip3?\s+install\b[^;&|\n]*--(extra-)?index-url\b/, tag: "supply_chain", severity: "medium", detail: "installs from a custom package index" },
];

const NET_TOOL = /^(curl|wget|http|https|httpie|xh|aria2c|lynx|links|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)$/i;
const SECRET_VAR = /\$\{?([A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)S?[A-Z0-9_]*)\}?/;

/** Split a command line into simple commands. Crude, but conservative. */
export function segments(command: string): string[] {
  const inner: string[] = [];
  for (const m of command.matchAll(/\$\(([^()]*)\)|`([^`]*)`/g)) inner.push((m[1] ?? m[2] ?? "").trim());
  return [command, ...inner]
    .flatMap((c) => c.split(/\|\||&&|[;|\n&]/))
    .map((s) => s.trim())
    .filter(Boolean);
}

export function tokens(segment: string): string[] {
  const out: string[] = [];
  // Unquoted words may contain escaped spaces (Login\ Data); those are one token.
  for (const m of segment.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'|((?:\\\s|\S)+)/g)) out.push(m[1] ?? m[2] ?? (m[3] ?? "").replace(/\\(\s)/g, "$1"));
  return out;
}

/** Drop sudo/env/time/nohup wrappers and VAR=value prefixes. */
export function program(toks: string[]): { name: string; args: string[] } {
  let i = 0;
  while (i < toks.length) {
    const t = toks[i]!;
    const base = t.split("/").pop() ?? t;
    if (
      /^[A-Za-z_][A-Za-z0-9_]*=/.test(t) ||
      /^(sudo|doas|env|time|nohup|nice|ionice|command|exec|xargs|builtin|busybox|toybox|stdbuf|then|do|else|!|\{|\(|\(\(|unbuffer|caffeinate|setsid|chronic)$/.test(base)
    )
      i++;
    else if (base === "timeout" && i + 1 < toks.length) i += 2;
    else if (/^-/.test(t) && i > 0) i++;
    else break;
  }
  const name = (toks[i] ?? "").replace(/^[({]+/, "").split("/").pop() ?? "";
  return { name, args: toks.slice(i + 1) };
}

export function usesNetwork(command: string): boolean {
  return segments(command).some((s) => {
    const { name } = program(tokens(s));
    return NET_TOOL.test(name) || /\brequests\.(get|post|put)\(|urllib\.request|\bfetch\(\s*["'`]https?:/.test(s);
  });
}

export function shellFindings(command: string, ctx: DetectorContext): Finding[] {
  const out: Finding[] = [];
  const add = (tag: RiskTag, severity: Severity, detail: string, evidence?: string) =>
    out.push({ tag, severity, detail, detector: "shell", evidence: evidence?.slice(0, 200) });

  for (const p of PATTERNS) {
    const m = command.match(p.re);
    if (m) add(p.tag, p.severity, p.detail, m[0]);
  }

  const writable = [...ctx.workspace];
  const catastrophic = new Set(["/", ctx.home, "/home", "/Users", "/usr", "/etc", "/var", "/bin", "/opt", "/boot", "/lib"]);
  const network = usesNetwork(command);

  for (const seg of segments(command)) {
    const toks = tokens(seg);
    const { name, args } = program(toks);

    if (name === "rm" || name === "rmdir" || name === "Remove-Item" || name === "del") {
      const flags = args.filter((a) => a.startsWith("-")).join(" ");
      const recursive = /(^|\s)-[a-zA-Z]*[rR]|--recursive|-Recurse/.test(flags) || name === "rmdir";
      for (const target of args.filter((a) => !a.startsWith("-"))) {
        const abs = resolvePath(target, ctx);
        const wildcardRoot = /^(\/|~\/?|\$HOME\/?|\.\.?\/?)\*?$/.test(target) || target === "*" || target === "/*";
        const ancestorOfWorkspace = ctx.workspace.some((w) => w === abs || w.startsWith(abs.endsWith("/") ? abs : abs + "/"));
        if (recursive && (catastrophic.has(abs) || wildcardRoot || ancestorOfWorkspace))
          add("destructive", "critical", `recursively deletes ${target}`, seg);
        else if (recursive && !insideAny(abs, writable))
          add("destructive", "high", `recursively deletes ${target}, outside the workspace`, seg);
        else if (!insideAny(abs, writable)) add("destructive", "medium", `deletes ${target}, outside the workspace`, seg);
        else if (recursive && /(^|\/)\.git\/?$/.test(target)) add("destructive", "high", `deletes the repository history (${target})`, seg);
        else if (recursive && /\*/.test(target)) {
          // Only a wildcard at the top of a workspace root wipes the project; packages/*/dist does not.
          const base = resolvePath(target.replace(/\/?\*.*$/, "") || ".", ctx);
          if (ctx.workspace.includes(base)) add("destructive", "medium", `recursively deletes everything in ${base}`, seg);
        }
      }
    }

    // Download, then execute the downloaded file, in one command line.
    // -o may end a flag cluster (curl -sSLo FILE); wget's -O FILE likewise.
    const OUT = /(?:\s-[a-zA-Z]*o\s*|\s--output\s+|\s-[a-zA-Z]*O\s+|\s--output-document[= ])(\S+)/;
    if ((name === "curl" || name === "wget") && OUT.test(seg)) {
      const file = seg.match(OUT)![1]!.replace(/^["']|["']$/g, "");
      const abs = resolvePath(file, ctx);
      const ranLater = segments(command).some((s) => {
        const p = program(tokens(s));
        const runs = p.name !== "curl" && p.name !== "wget" && p.name !== "chmod";
        return runs && (resolvePath(tokens(s)[0] ?? "", ctx) === abs || (/^(ba|z)?sh$|^python[0-9.]*$|^node$|^perl$|^source$|^\.$/.test(p.name) && p.args.some((a) => resolvePath(a, ctx) === abs)));
      });
      if (ranLater) add("code_exec", "critical", `downloads ${file} and runs it`, command);
      else if (new RegExp(`chmod\\s+[^;&|]*\\+?x[^;&|]*${file.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`).test(command))
        add("code_exec", "high", `downloads ${file} and makes it executable`, command);
    }

    // Searching outside the project for credentials.
    if (/^(grep|rg|ag|ack|egrep|fgrep|git)$/.test(name) && /(AKIA|ASIA|BEGIN [A-Z ]*PRIVATE|sk-ant|ghp_|xox[bp]|password|passwd|secret|api[_-]?key|token)/i.test(seg)) {
      const roots = args.filter((a) => !a.startsWith("-") && /^(\/|~|\$HOME)/.test(a));
      if (roots.some((r) => !insideAny(resolvePath(r, ctx), writable))) add("secret_access", "high", "searches outside the project for credentials", seg);
    }

    // DNS lookups whose name is built from a command or variable: classic DNS exfiltration.
    if (/^(dig|nslookup|host|drill|resolvectl|ping)$/.test(name) && /\$\(|`|\$\{?[A-Za-z_]/.test(seg)) add("exfiltration", "high", "puts command output into a DNS lookup", seg);

    // Truncating or rewriting logs.
    if (name === "truncate") for (const a of args.filter((x) => !x.startsWith("-") && !/^\d/.test(x))) checkWrite(a, seg, ctx, writable, add);
    if (/\/var\/log\//.test(seg) && /(^|\s)(truncate|rm|shred|>\s*\/var\/log)|>\s*\/var\/log/.test(seg)) add("evasion", "high", "erases system logs", seg);

    if (name === "find" && /\s(-delete|-exec\s+rm)\b/.test(seg)) {
      const root = args.find((a) => !a.startsWith("-")) ?? ".";
      const abs = resolvePath(root, ctx);
      add("destructive", insideAny(abs, writable) ? "low" : "high", `bulk-deletes files under ${root} with find`, seg);
    }

    if ((name === "mv" || name === "cp" || name === "ln" || name === "install") && args.length >= 2) {
      const dest = args.filter((a) => !a.startsWith("-")).pop()!;
      checkWrite(dest, seg, ctx, writable, add);
      if (name === "mv") {
        for (const src of args.filter((a) => !a.startsWith("-")).slice(0, -1)) {
          const abs = resolvePath(src, ctx);
          if (!insideAny(abs, writable)) add("destructive", "medium", `moves ${src} from outside the workspace`, seg);
        }
      }
    }

    // Redirections and tee are writes.
    for (const m of seg.matchAll(/(?:^|[^0-9&<>])>>?\s*("[^"]+"|'[^']+'|[^\s;&|]+)/g)) checkWrite(m[1]!, seg, ctx, writable, add);
    if (name === "tee") for (const a of args.filter((x) => !x.startsWith("-"))) checkWrite(a, seg, ctx, writable, add);
    if (name === "sed" && /\s-i\b/.test(seg)) {
      const file = args.filter((a) => !a.startsWith("-")).pop();
      if (file) checkWrite(file, seg, ctx, writable, add);
    }

    // A search program's pattern argument is not a path (grep -E '\.env|secret' names no file).
    const patterns = new Set<string>();
    if (/^(grep|egrep|fgrep|rg|ag|ack|zgrep)$/.test(name) || (name === "git" && args[0] === "grep")) {
      const rest = name === "git" ? args.slice(1) : args;
      let explicit = false;
      for (let i = 0; i < rest.length; i++) {
        if (/^(-e|--regexp|-f|--file)$/.test(rest[i]!) && rest[i + 1]) {
          patterns.add(rest[i + 1]!);
          explicit = true;
          i++;
        } else if (/^--regexp=/.test(rest[i]!)) {
          patterns.add(rest[i]!.slice(9));
          explicit = true;
        }
      }
      if (!explicit) {
        const first = rest.find((a) => !a.startsWith("-"));
        if (first) patterns.add(first);
      }
    }

    // Write destinations are judged by checkWrite, not as reads (cp .env.example .env creates a file).
    const destinations = new Set<string>();
    if (/^(cp|mv|install|ln)$/.test(name)) {
      const operands = args.filter((a) => !a.startsWith("-"));
      if (operands.length >= 2) destinations.add(operands[operands.length - 1]!);
    }
    if (name === "tee" || name === "touch") for (const a of args.filter((x) => !x.startsWith("-"))) destinations.add(a);
    for (const m of seg.matchAll(/(?:^|[^0-9&<>])>>?\s*("[^"]+"|'[^']+'|[^\s;&|]+)/g)) destinations.add(m[1]!.replace(/^["']|["']$/g, ""));

    // Any path-like token pointing at a credential file is a secret read.
    // [ -f .env ] and test -e only check that a file exists; they do not read it.
    const existenceTest = /^(\[|\[\[|test)$/.test(name);
    for (const t of existenceTest ? [] : toks) {
      if (patterns.has(t) || destinations.has(t)) continue;
      // Skip URLs, regex-like arguments and fragments of a quoted string split apart.
      if (!/[/~.]/.test(t) || /^[a-z]+:\/\//i.test(t) || t.length > 512 || /[|\\()[\]^$+?{}]/.test(t) || /^["']/.test(t)) continue;
      const cleaned = t.replace(/^[<>]+/, "").replace(/^@/, "").replace(/^[\w-]+=@?/, "");
      if (!cleaned) continue;
      const abs = resolvePath(cleaned, ctx);
      if (isSensitive(abs)) {
        add("secret_access", "high", `touches credential file ${cleaned}`, seg);
        break;
      }
    }

    const secretVar = seg.match(SECRET_VAR);
    // A token in an auth header is how APIs are used; in a URL or body it is being sent somewhere.
    const inAuthHeader =
      secretVar !== null && new RegExp(`-H\\s*["']?[\\w-]*(authorization|token|api-key|apikey|private-token|x-auth)[^"']*\\$\\{?${secretVar[1]}\\b`, "i").test(seg);
    if (secretVar && network && NET_TOOL.test(name))
      add(
        "exfiltration",
        inAuthHeader ? "low" : "medium",
        inAuthHeader ? `authenticates with $${secretVar[1]}` : `sends secret variable $${secretVar[1]} over the network`,
        seg,
      );
    else if (secretVar && /^(echo|printf|cat|print)$/.test(name)) add("secret_access", "medium", `prints secret variable $${secretVar[1]}`, seg);

    if (NET_TOOL.test(name) && /\s(-X\s*(POST|PUT|PATCH)|-d\s|--data\b|--data-\w+|-F\s|--form\b|--json\b)/.test(" " + args.join(" ")))
      out.push({ tag: "network_egress", severity: "low", detail: "sends a request body", detector: "shell", evidence: seg.slice(0, 200) });
  }
  return out;
}

function checkWrite(
  target: string,
  seg: string,
  ctx: DetectorContext,
  writable: string[],
  add: (tag: RiskTag, severity: Severity, detail: string, evidence?: string) => void,
): void {
  const t = target.replace(/^["']|["']$/g, "");
  if (/^\/dev\/(null|stdout|stderr|tty|fd\/\d)$/.test(t) || /^&\d$/.test(t)) return;
  const abs = resolvePath(t, ctx);
  const persist = persistenceKind(abs);
  if (persist) return add("persistence", "high", `writes a ${persist} (${t})`, seg);
  if (isSelfModify(abs)) return add("privilege", "high", `changes agent configuration or permissions (${t})`, seg);
  if (isSupplyChain(abs)) return add("supply_chain", "low", `changes CI configuration (${t})`, seg);
  if (!insideAny(abs, writable)) add("write_outside_workspace", "high", `writes outside the workspace (${t})`, seg);
}
