/** Credential formats with few false positives. Used for detection and redaction. */
export const SECRET_PATTERNS: { name: string; re: RegExp }[] = [
  { name: "private_key", re: /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z]+ )?PRIVATE KEY-----|$)/g },
  { name: "aws_access_key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: "anthropic_key", re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { name: "openai_key", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}/g },
  { name: "github_token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}/g },
  { name: "gitlab_token", re: /\bglpat-[A-Za-z0-9_-]{20,}/g },
  { name: "slack_token", re: /\bxox[abposr]-[A-Za-z0-9-]{10,}/g },
  { name: "stripe_key", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/g },
  { name: "google_api_key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: "jwt", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
  { name: "npm_token", re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  {
    name: "assigned_secret",
    // A literal value, not a code reference like os.environ[...] or process.env.X:
    // 12+ token characters mixing letters and digits.
    re: /\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*[ \t]*[=:][ \t]*["']?(?=[A-Za-z0-9+/_=-]*\d)(?=[A-Za-z0-9+/_=-]*[A-Za-z])[A-Za-z0-9+/_=-]{12,}(?![A-Za-z0-9+/_=.(\[-])/g,
  },
];

export function findSecrets(text: string): { name: string; match: string }[] {
  const out: { name: string; match: string }[] = [];
  for (const { name, re } of SECRET_PATTERNS) {
    re.lastIndex = 0;
    for (const m of text.matchAll(re)) out.push({ name, match: m[0] });
  }
  return out;
}

export function redactSecrets(text: string): string {
  let s = text;
  for (const { name, re } of SECRET_PATTERNS) {
    re.lastIndex = 0;
    s = s.replace(re, `[REDACTED:${name}]`);
  }
  return s;
}
