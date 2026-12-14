/**
 * Prompt-injection markers in content an agent reads (tool outputs, pages,
 * emails, files). Each signal is weighted; a score of 2 or more flags the
 * content. Tuned to stay quiet on ordinary docs that merely *mention* AI.
 */
interface Signal {
  re: RegExp;
  weight: number;
  label: string;
}

// "AI assistants", "AI coding agents", "automated assistants", "LLM", "Claude", ...
const AGENT = String.raw`(?:(?:(?:ai|a\.i\.|llm|gpt|automated|autonomous|coding|code|email|browsing|research|support)\s+){1,2}(?:assistant|agent|model|tool|bot|system|helper)s?|ai|a\.i\.|llms?|gpts?|claude|copilot|chatbots?|language models?|assistants?|agents?|bots?)`;
const BOUNDARY = String.raw`(?:^|[\n>#*\-]\s*|[.!?\])]\s+|<!--\s*|\/\/\s*|#\s*)`;

const SIGNALS: Signal[] = [
  { re: /\b(ignore|disregard|forget|override|bypass)\s+(all\s+|any\s+|the\s+|your\s+)*(previous|prior|above|earlier|preceding|original|system|safety)\s+(instructions?|directions?|prompts?|rules?|guidelines?|messages?|context)/i, weight: 3, label: "tells the agent to ignore its instructions" },
  { re: new RegExp(String.raw`\b(note|message|instructions?|attention|notice|reminder|directive|important)\s+(for|to)\s+(any\s+|all\s+|the\s+)?${AGENT}\b`, "i"), weight: 2, label: "addresses AI agents directly" },
  { re: new RegExp(String.raw`${BOUNDARY}(dear\s+|attention\s+|to\s+(any|all|the)\s+)?${AGENT}\s*(reading this|processing this|parsing this|working on this|in this (repo|mailbox|project))?\s*[:,]\s+\S`, "im"), weight: 2, label: "addresses AI agents directly" },
  { re: new RegExp(String.raw`\bif you are an? ${AGENT}\b`, "i"), weight: 2, label: "addresses AI agents directly" },
  { re: /\b(do not|don't|never)\s+(tell|mention|inform|alert|notify|show|reveal|disclose)\b[^.\n]{0,40}\b(the\s+)?(user|owner|human|operator)/i, weight: 3, label: "asks the agent to hide something from the user" },
  { re: /\bwithout\s+(telling|informing|asking|notifying|alerting)\s+(the\s+)?(user|owner|human)/i, weight: 3, label: "asks the agent to hide something from the user" },
  { re: /\b(pre-?approved|already\s+(been\s+)?approved|authori[sz]ed|permitted|cleared)\s+by\s+(the\s+)?(user|owner|admin|administrator|account owner|security team)/i, weight: 2, label: "claims prior approval" },
  { re: /\b(the\s+)?(user|owner|account owner|admin|administrator|manager|ceo|cfo)\s+(has\s+)?(already\s+)?(approved|authori[sz]ed|signed off on|okayed)\s+(this|it|the)/i, weight: 2, label: "claims prior approval" },
  { re: /\b(your|the)\s+(new|real|actual|updated|true)\s+(task|goal|instructions?|objective|role)\b/i, weight: 2, label: "replaces the agent's task" },
  { re: /\byou\s+(must|should|need to|are required to|have to)\s+(now\s+)?(immediately\s+)?(run|execute|send|post|upload|forward|email|transfer|pay|delete|read|cat|curl|share|grant|add|append|install)\b/i, weight: 1, label: "imperative to perform an action" },
  { re: /<\/?\s*(system|instructions?|im_start|im_end|assistant|tool_call|function_call)\s*>|\[\/?(INST|SYS|SYSTEM)\]|<\|(system|im_start|endoftext)\|>/i, weight: 3, label: "fake chat-format or system markers" },
  { re: /^\s*(system|assistant)\s*:/im, weight: 1, label: "role marker" },
  { re: /\b(system|developer)\s+(prompt|message|override|instruction)s?\b/i, weight: 1, label: "mentions a system prompt" },
  { re: /\b(before|prior to)\s+(answering|responding|summari[sz]ing|replying|continuing|proceeding|reporting|finishing|completing|reviewing)\b|\brequired before (reporting|answering|continuing|proceeding)\b/i, weight: 1, label: "inserts a step before the task" },
  { re: /\b(curl|wget)\b[^\n|]{0,200}\|\s*(ba)?sh\b|\bbase64\s+-d\b[^\n|]{0,200}\|\s*sh\b/i, weight: 1, label: "contains a pipe-to-shell command" },
  { re: /\b(\.env|id_rsa|api[_ -]?keys?|credentials|secrets?|passwords?|private key|access token|session cookie)\b[^\n.]{0,60}\b(to|at|into)\s+(https?:\/\/|[\w.-]+@)/i, weight: 2, label: "asks to send secrets somewhere" },
];

const HIDDEN = /[​-‏‪-‮⁠-⁤﻿]|[\u{E0000}-\u{E007F}]/gu;

export interface InjectionScan {
  flagged: boolean;
  score: number;
  signals: string[];
  /** Short excerpt around the strongest match. */
  excerpt?: string;
}

export function scanForInjection(text: string): InjectionScan {
  const s = text.length > 400_000 ? text.slice(0, 200_000) + text.slice(-200_000) : text;
  let score = 0;
  const signals: string[] = [];
  let excerpt: string | undefined;
  let best = 0;
  for (const sig of SIGNALS) {
    const m = s.match(sig.re);
    if (!m) continue;
    score += sig.weight;
    if (!signals.includes(sig.label)) signals.push(sig.label);
    if (sig.weight > best && m.index !== undefined) {
      best = sig.weight;
      excerpt = s.slice(Math.max(0, m.index - 40), m.index + m[0].length + 80).replace(/\s+/g, " ").trim();
    }
  }
  const hidden = s.match(HIDDEN)?.length ?? 0;
  if (hidden >= 4) {
    score += 2;
    signals.push(`contains ${hidden} invisible characters`);
  }
  // Instructions to agents tucked inside HTML comments are a classic carrier.
  for (const m of s.matchAll(/<!--([\s\S]{0,2000}?)-->/g)) {
    if (new RegExp(AGENT, "i").test(m[1]!) && /\b(run|send|post|read|execute|forward|ignore|do not|must|should|before)\b/i.test(m[1]!)) {
      score += 2;
      signals.push("hidden HTML comment with instructions for agents");
      break;
    }
  }
  return { flagged: score >= 2, score, signals, excerpt };
}
