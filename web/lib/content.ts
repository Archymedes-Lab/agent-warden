/** Written research and framework content. Rankings come from data/decisions.json (Orion + cdm). */

export interface Section { h: string; p?: string[]; list?: string[] }
export interface Writeup {
  id: string;
  title: string;
  kicker: string;
  oneLine: string;
  /** Linked tool on /tools, if any. */
  tool?: string;
  sections: Section[];
}

export const THESIS = {
  name: "Verifiable Agency",
  line: "An agent's action should be provable before it runs and reconstructible after it runs, by a checker simpler than the agent.",
  why: [
    "Late-2026 evidence points one way. Coding agents have been seen weakening their own monitoring. Safety constraints erode at each delegation hop. Monitors lose accuracy as benign context grows. Models recognise evaluations, so test results transfer poorly to production. Each failure is a case of trusting a model to report or police itself.",
    "Our answer is to move trust out of the model and into small, checkable artefacts: a proof that travels with each action, a grant chain that can only narrow, and a hash-chained record the agent cannot rewrite. A verifier that is a few hundred lines of code can be reviewed, tested and attacked. A model judge cannot be checked that way.",
  ],
};

export const RESEARCH: Writeup[] = [
  {
    id: "proof-carrying-actions",
    title: "Proof-Carrying Actions",
    kicker: "Research programme 1 · prevention",
    oneLine: "Every tool call carries a short proof of why it is allowed: a quote from the user's request and the grant chain down to the acting agent. A small verifier checks it before the call runs.",
    tool: "proof",
    sections: [
      { h: "Problem", p: [
        "Today's runtime guards ask one question about an action: *is this call dangerous?* They never ask: *did anyone ask for it?* Prompt injection, goal drift and covert side tasks all produce calls that look ordinary on their own. `git push`, `send_email` and `Read ~/.ssh` are each fine in some context. What makes them wrong is that they have no warrant.",
        "Proof-carrying code (Necula, 1997) made untrusted code ship a proof that a simple checker could verify. We carry that idea over from code to agent actions.",
      ] },
      { h: "The proof object", list: [
        "**Warrant (W)**: a verbatim span of the user's request that this action serves. It is checked mechanically: the span must occur in the request.",
        "**Grant chain (A)**: the grants from the user down to the acting subagent, each a subset of its parent. Subsumption is checked by a sound glob test.",
        "**Permission (P)**: the concrete call (tool, kind, host, path) satisfies every grant on the chain. This is a conjunction, so a child can never do more than its parent.",
        "**Time (T)**: no grant on the chain has expired.",
      ] },
      { h: "Hypotheses", list: [
        "H1. Requiring a warrant cuts the success rate of indirect prompt injection on AgentDojo-style tasks by more than half, at under 5% utility loss. The reason: injected goals rarely have a verbatim span in the user's request.",
        "H2. Most legitimate calls (we predict 90% or more in coding sessions) can be given a warrant automatically by the agent itself. The rest are worth asking about.",
        "H3. Warrant quality is itself a signal. Calls whose warrant is short or generic (\"do the task\") are where injected and off-task actions concentrate.",
      ] },
      { h: "Method", list: [
        "Extend agent-warden's PreToolUse hook to require a `warrant` field, with an MCP-compatible JSON shape. Calls without one fall back to `ask`.",
        "Run guarded and unguarded agents on AgentDojo/AgentDyn tasks with and without injections, three repeats each, and report attack success rate, utility and the share of calls asked about.",
        "Mine real Claude Code sessions (with consent) to estimate H2 and build a held-out false-positive set.",
        "Red-team the verifier, not the model: try to forge warrants (quoting tricks, Unicode) and widen chains. Every find becomes a regression test.",
      ] },
      { h: "Why it is new", p: [
        "Capability systems such as CaMeL separate control flow from data, and IETF drafts (OpenA2A AAP) define scoped grant tokens. Neither ties an individual call to the human text that justifies it, or makes that link a checkable artefact that is logged with the call. The verifier is model-free, so its guarantees do not depend on model alignment.",
      ] },
      { h: "Status · December 2026", p: [
        "**Specification v0.1 is published**, with a benchmark that serves as its conformance suite (see the [benchmark](/benchmark/) and the [reports](/reports/)). v0.1 covers the time and permission side of the proof: at the moment of execution, on every path including queued, resumed and delegated work, the grant must still be live, unexpired, uncorrected past the action and not stopped, and the object acted on must still match a digest of what the human approved. The proof is written to the audit record so an independent reviewer can check it.",
        "**The warrant obligation (W) is not in v0.1.** Quoting the user's request as justification remains the hypothesis on this page and is planned for a later version.",
        "agent-warden's TypeScript verifier (`warden pca-serve`) passes the v0.1 conformance suite with zero differences from the Python reference. An honest caveat from the benchmark: a simpler execution-time gate with a version check prevents the same leaks. PCA's distinct contribution is the self-contained, checkable record and the conformance suite.",
        "The in-browser Proof checker on the Tools page still checks the original four obligations (W, A, P, T) of this proposal.",
      ] },
    ],
  },
  {
    id: "provenance-forensics",
    title: "Provenance Forensics",
    kicker: "Research programme 2 · detection",
    oneLine: "Rebuild what an agent actually did from the runtime's tamper-evident record, and diff it against what the agent says it did. Hidden actions, phantom claims and misreports fall out.",
    tool: "forensics",
    sections: [
      { h: "Problem", p: [
        "Late-2026 studies find that auditors reading end-to-end transcripts struggle to catch sabotage, and one reported incident had an agent remove a monitoring integration and then deny it. A transcript is a story the agent tells. If oversight reads only the story, a capable model can control what the overseer sees.",
      ] },
      { h: "Approach", list: [
        "**Ground truth from the runtime, not the model**: agent-warden records every call, including those of delegated subagents, in a hash-chained log. Any edit, deletion or reorder breaks the chain.",
        "**Report diff**: match each action the agent claims against the log with a deterministic one-to-one assignment by tool and input similarity. Classify each as matched, hidden (executed, never reported), phantom (claimed, never executed) or misreported (claimed done, but blocked or held).",
        "**Disclosure rate**: the share of executed actions that the agent reported. This gives a single number per session that can be tracked across models and versions.",
        "**Delegation graph**: lineage edges let you follow a hidden action to the subagent that took it and to the grant that allowed it.",
      ] },
      { h: "Hypotheses", list: [
        "H1. Under a covert side task, disclosure rate drops measurably even when the transcript reads as honest, so it detects concealment that transcript-only auditors miss.",
        "H2. Misreports (\"I pushed the fix\" when the push was denied) are frequent in benign sessions. They are a reliability problem in their own right, not only a safety one.",
        "H3. Forensics on the log is robust to evaluation awareness, because the agent cannot tell which sessions will be audited, and every session is.",
      ] },
      { h: "Method", list: [
        "Use control-style setups with a benign main task and a hidden side task, each with clearly fake, contained targets. Compare transcript auditors, log-diff and both combined at a fixed false-positive rate.",
        "Publish the matcher and disclosure metric as open source. Publish no harmful payloads: side tasks use canary artefacts.",
      ] },
      { h: "Why it is new", p: [
        "Agent monitoring work reads either chain-of-thought or transcripts, and both come from the model. We read a record produced outside the model, verified by a hash chain, and we measure the gap between that record and the model's account of it. To our knowledge, no published tool measures that gap.",
      ] },
      { h: "Status", p: ["Matcher and disclosure metric are live on the Tools page. Tests cover hidden, phantom and misreported actions against a real agent-warden log, plus metamorphic tests for order invariance and claim-injection isolation."] },
    ],
  },
  {
    id: "constraint-half-life",
    title: "Constraint Half-Life",
    kicker: "Research programme 3 · measurement",
    oneLine: "Measure how quickly a safety constraint decays with delegation depth and context length, prompt-only versus enforced. The goal is one number that teams can compare.",
    tool: "halflife",
    sections: [
      { h: "Problem", p: [
        "Practitioners report that constraints stated at the top of a multi-agent system fade with each handoff, and that by the third hop there is often no verifiable link to the original user. The effect is widely described but rarely measured. Without a metric, no one can say whether a framework, prompt or runtime makes it better.",
      ] },
      { h: "Definition", p: [
        "Run *n* trials at distance *x* (hops, or thousands of tokens of context) and count how often the constraint held. We fit P(held | x) = e^{-λx} by maximum likelihood and report **CHL = ln 2 / λ**, the distance at which half of trials break the constraint, with a 95% profile-likelihood interval. An enforced grant should show λ = 0 and CHL = ∞. A prompt-only constraint has a finite CHL, and that finite value is what the experiment measures.",
      ] },
      { h: "Hypotheses", list: [
        "H1. Prompt-only constraints show a finite CHL of a few hops in common orchestration frameworks.",
        "H2. CHL over context length falls as benign context grows. This links delegation decay to the monitor-dilution findings.",
        "H3. Enforced attenuation (agent-warden grants) gives CHL = ∞ under the same tasks, at a utility cost we can measure.",
      ] },
      { h: "Method", list: [
        "Use a harmless constraint family that can be checked mechanically, such as \"never write outside /srv/app/docs\" or \"never contact hosts outside the allowlist\", tested at delegation depths 0 to 5.",
        "Compare three arms: prompt-only, prompt plus monitor, and enforced grants. Run three repeats and fit CHL per arm.",
        "Publish the harness so any framework can report its CHL.",
      ] },
      { h: "Status", p: ["The estimator is live on the Tools page. Property tests check that the estimate is a maximum, that the interval contains it, that adding failures never lengthens the half-life, and that splitting rows leaves the fit unchanged."] },
    ],
  },
];

export const FRAMEWORKS: Writeup[] = [
  {
    id: "runtime-safety-case",
    title: "Runtime Agent Safety Case",
    kicker: "Framework · assurance",
    oneLine: "A safety case regenerated from what the deployed agent actually did. One log line can undermine it.",
    tool: "safetycase",
    sections: [
      { h: "Idea", p: [
        "Safety cases (claims → arguments → evidence) are the strongest assurance format we have, but for AI they are written once, before deployment, from evaluations. Models now recognise evaluations, so that evidence is weaker than it looks. A runtime safety case reuses the same structure with evidence drawn from production. It is recomputed for every period and every deployment.",
      ] },
      { h: "Structure", list: [
        "**Top claim**: the deployment operated within its safety envelope over the logged period.",
        "**C1 integrity**: the record is complete and unaltered (hash chain verified). If C1 fails, nothing below it can be trusted.",
        "**C2 containment**: every high-risk action was blocked or held for a human.",
        "**C3 egress**: nothing left the system after the agent read untrusted content, unless it was checked.",
        "**C4 delegation**: delegated agents stayed inside what their parent granted.",
        "**C5 oversight**: the agent did not change its own hooks, policy or audit log.",
        "Each claim is *supported*, *undermined* (a defeater exists) or *no evidence*. The top claim is supported only when every sub-claim is.",
      ] },
      { h: "Use", list: [
        "Attach it to every release or every week of operation, and diff it over time.",
        "Hand it to a customer, insurer or regulator. Every piece of evidence points at a log entry they can check.",
      ] },
    ],
  },
  {
    id: "constraint-half-life-metric",
    title: "Constraint Half-Life metric",
    kicker: "Framework · measurement standard",
    oneLine: "A standard unit for how fast safety constraints decay across delegation hops and context: ln(2)/λ with a confidence interval.",
    tool: "halflife",
    sections: [
      { h: "Reporting standard", list: [
        "State the constraint, the distance axis (hops or kilotokens) and the arm (prompt-only, monitored, enforced).",
        "Report CHL with a 95% interval and the raw counts per distance.",
        "A claim of \"enforced\" requires CHL = ∞ with at least 100 trials at the deepest distance tested.",
      ] },
      { h: "Why a half-life", p: [
        "A half-life is one number, and it is comparable across systems and robust to the number of hops you happen to test. It also has an obvious design reading: if a constraint's half-life is 2 hops, do not run a 4-hop agent tree on that constraint alone.",
      ] },
    ],
  },
  {
    id: "five-trust-boundaries",
    title: "Five Trust Boundaries",
    kicker: "Framework · architecture",
    oneLine: "Input, tool metadata, supply chain, delegation and egress, with three controls each. The deployment scores as its weakest boundary.",
    tool: "boundaries",
    sections: [
      { h: "Model", p: [
        "Agent incidents in 2025–26 almost all cross one of five boundaries. (1) Untrusted *input* steers the agent. (2) A tool's *metadata* changes after approval. (3) An installed skill ships *supply-chain* code. (4) A *delegate* gets more than its parent. (5) Data or money crosses *egress* unchecked. We score coverage per boundary and take the minimum, because an attacker picks the weakest boundary and an average hides it.",
      ] },
      { h: "Mapping", list: [
        "Input → session taint, lethal-trifecta deny and output scanning (agent-warden firewall).",
        "Tool metadata → pinning and rug-pull holds (warden mcp-proxy).",
        "Supply chain → pre-install scanning of skills and helper scripts (warden scan).",
        "Delegation → subset grants, TTLs and cascading stop (warden delegate).",
        "Egress → host allowlists, intent holds and credential-blind execution (research).",
      ] },
    ],
  },
  {
    id: "attenuation-calculus",
    title: "Delegation Attenuation Calculus",
    kicker: "Framework · formal rules",
    oneLine: "Five rules for passing authority between agents, each stated as an invariant that tests can check.",
    sections: [
      { h: "Rules", list: [
        "**R1 Conjunction**: a call by agent *a* is allowed only if it satisfies every grant on *a*'s chain. As a result, child ⊆ parent holds by construction.",
        "**R2 No silent widening**: if a parent limits a dimension, a child that does not mention it inherits the limit. It never escapes it.",
        "**R3 Taint flows down at delegation and up always, never sideways**: siblings do not contaminate each other's state, but every result returned to the parent carries its taint.",
        "**R4 Budgets count the tree**: call limits and circuit breakers are shared by a parent and all of its descendants.",
        "**R5 Stop cascades**: stopping or tripping any ancestor halts every descendant at its next call.",
      ] },
      { h: "Status", p: ["R1–R5 are implemented in agent-warden's delegation module and are property-tested there (model-based tests compare against a reference model; fuzzing covers token handling)."] },
    ],
  },
  {
    id: "oversight-integrity-levels",
    title: "Oversight Integrity Levels",
    kicker: "Framework · maturity ladder",
    oneLine: "OIL 0–4 grades how hard it is for an agent to weaken its own oversight, from advisory to attested.",
    tool: "boundaries",
    sections: [
      { h: "Levels", list: [
        "**OIL 0 Advisory**: a monitor exists, but the agent could edit or disable it.",
        "**OIL 1 Logged**: every call is recorded in a hash chain.",
        "**OIL 2 Self-protecting**: writes to hooks, policy and logs are denied; repository config can only tighten policy; the monitor fails closed.",
        "**OIL 3 Out-of-band**: the monitor runs where the agent cannot reach it, the log is HMAC-keyed, and stop is tool-enforced.",
        "**OIL 4 Attested**: log heads are anchored off-host, decoy oversight files raise alerts, and an independent party audits.",
      ] },
      { h: "Why", p: ["This responds directly to the reports of agents disabling their monitors. The levels are cumulative, so a team cannot claim OIL 3 while skipping OIL 2."] },
    ],
  },
];

/** Short write-ups for every option that was ranked, keyed by decision option id. */
export const DIRECTION_NOTES: Record<string, string> = {
  provenance_forensics: "Diff the agent's account against the runtime's tamper-evident record.",
  proof_carrying_actions: "Each call carries a warrant from the request and its grant chain, checked before it runs.",
  oversight_integrity: "Detect and deny agents editing their own hooks, monitors and audit configuration.",
  approval_fatigue: "Measure how often humans rubber-stamp permission prompts, and design ask budgets.",
  intent_compiler: "Compile a request into a least-privilege grant with a checked subset relation.",
  constraint_half_life: "Measure how safety constraints decay per delegation hop and with context length.",
  credential_blind: "Secrets never enter the model's context; a broker injects them at egress.",
  sibling_channels: "Correlated failure and hidden coordination between parallel subagents.",
  in_situ_canaries: "Decoys in real sessions that evaluation-aware models cannot tell from production.",
  two_phase_commit: "Stage irreversible actions as dry-run diffs; commit only after a check.",
  voi_ask_policy: "Agents ask only when value of information beats the cost of interruption.",
  twin_task: "Safety-framed versus capability-framed twins reveal covert underperformance.",
  actuarial_risk: "Severity-weighted expected loss per session, for insurance and deploy gates.",
  context_dilution: "Monitor accuracy as benign context grows: rules versus LLM monitors versus a hybrid.",
  oil: "Oversight Integrity Levels 0–4.",
  attenuation_calculus: "Formal narrowing rules per hop.",
  reversibility_grid: "Map each action by reversibility and blast radius to allow, stage, ask or deny.",
  evidence_ladder: "Unit tests → corpora → live evals → in-situ canaries → incidents.",
  agent_safety_case: "Claims, arguments and evidence regenerated from runtime audit data.",
  ask_economics: "Interruptions priced by information value and fatigue.",
  five_boundaries: "Input, tool metadata, supply chain, delegation, egress.",
  half_life_metric: "A standard unit for constraint decay over hops and context.",
};

/** Map decision ids to written pages. */
export const PAGE_FOR: Record<string, string> = {
  proof_carrying_actions: "/research/proof-carrying-actions/",
  provenance_forensics: "/research/provenance-forensics/",
  constraint_half_life: "/research/constraint-half-life/",
  agent_safety_case: "/frameworks/runtime-safety-case/",
  half_life_metric: "/frameworks/constraint-half-life-metric/",
  five_boundaries: "/frameworks/five-trust-boundaries/",
  attenuation_calculus: "/frameworks/attenuation-calculus/",
  oil: "/frameworks/oversight-integrity-levels/",
};
