export { auditOutcomes, WardenOutcomeError } from "./outcomes.ts";
export type { TaskAction } from "./task-actions.ts";
export * from "./types.ts";
export { Firewall, type FirewallOptions, type CheckOptions } from "./firewall.ts";
export { DEFAULT_POLICY, resolvePolicy, tighten, ruleMatches, subagentGrants, type Policy, type PolicyInput, type Rule, type Match } from "./policy.ts";
export { normalize, resolveKind } from "./normalize.ts";
export { runDetectors, findSecrets, redactSecrets, EXFIL_HOSTS, type DetectorContext } from "./detectors/index.ts";
export { AuditLog, verifyAudit, redactValue, type AuditEntry, type VerifyResult } from "./audit.ts";
export { MemorySessionStore, FileSessionStore, freshSession, type SessionState, type SessionStore } from "./session.ts";
export { guard, WardenBlockedError, type GuardOptions } from "./adapters/wrap.ts";
export { handleClaudeCodeHook, subagentSession, type ClaudeCodeHookInput, type HookResult } from "./adapters/claude-code.ts";
export {
  cleanGrant,
  grantFindings,
  encodeDelegationToken,
  decodeDelegationToken,
  earliestExpiry,
  type Grant,
  type GrantEntry,
  type Delegation,
  type DelegateOptions,
  type DelegationTokenPayload,
} from "./delegation.ts";
export { loadPolicy, wardenHome } from "./config.ts";
export { FileHalt, MemoryHalt, type HaltSource, type HaltState, type Halted } from "./halt.ts";
export { scanForInjection, type InjectionScan } from "./detectors/injection.ts";
export { commandVariants, codeToCommands } from "./detectors/deobfuscate.ts";
export { McpGateway, HELD_CODE, type GatewayOptions, type JsonRpc, type Routed } from "./mcp/gateway.ts";
export { scanToolMetadata, toolHash, metadataText, type McpTool, type MetadataScan } from "./mcp/metadata.ts";
export { MemoryPinStore, FilePinStore, approvePins, type PinStore, type PinState, type ToolPin } from "./mcp/pins.ts";
export { runStdioGateway } from "./mcp/stdio.ts";
export { scanPaths, scanFile, scanSkillText, supplyChainSeverity, shellLines, type ScanFinding, type ScanReport, type ScanOptions } from "./scan.ts";
export { verify as verifyPca, materialDigest, scopeAdmits, PCA_POLICY, type PcaRequest, type PcaResult, type PcaProof, type PcaEvent, type PcaGrant, type PcaScope } from "./pca.ts";
