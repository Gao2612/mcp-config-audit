export { audit, type AuditOptions } from "./audit.js";
export { CHECKS, RULES, type CheckId, type CheckInfo, type RuleInfo } from "./checks.js";
export { formatJson, formatSarif, formatText } from "./report.js";
export { runSelfTest, type SelfTestResult } from "./selfTest.js";
export type { AuditResult, Finding, Grade, RuleId, Severity } from "./types.js";
export { VERSION } from "./version.js";
