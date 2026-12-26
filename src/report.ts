import { CHECKS, RULES } from "./checks.js";
import { SEVERITIES, type AuditResult, type Severity } from "./types.js";

/**
 * Evidence is quoted from files somebody else wrote. Control characters could
 * repaint the terminal, and invisible ones would hide the very thing reported.
 */
export function printable(text: string): string {
  return text.replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ufff9-\ufffb]|[\u{E0000}-\u{E01EF}]/gu, (c) =>
    c === "\n" || c === "\t" || c === "\r" ? " " : `\\u{${(c.codePointAt(0) ?? 0).toString(16)}}`
  );
}

export function formatText(r: AuditResult): string {
  const { summary } = r;
  const lines: string[] = [];
  lines.push(`mcp-config-audit v${r.version}`);
  lines.push(`Target: ${printable(r.target)}`);
  lines.push(`Read ${count(summary.files, "file")}, ${count(summary.servers, "server entry", "server entries")}, ${count(summary.tools, "tool")}`);
  lines.push(summary.score === null ? `Score: not graded, because ${printable(summary.ungraded ?? "")}` : `Score: ${summary.score}/100 (grade ${summary.grade})`);
  lines.push(`Findings: ${SEVERITIES.map((s) => `${summary.bySeverity[s]} ${s}`).join(", ")}${summary.bySeverity.low > 0 ? " (low ones are hints and do not lower the score)" : ""}`);
  lines.push("");
  if (r.findings.length === 0) lines.push(summary.files === 0 ? "Nothing was audited." : "No findings in what was read.");
  for (const f of r.findings) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId} ${f.title}`);
    lines.push(`  Where:   ${printable(f.file)}:${f.line}:${f.column}${f.path ? `  ${printable(f.path)}` : ""}`);
    lines.push(`  Server:  ${printable(f.server)}`);
    lines.push(`  Found:   ${printable(f.evidence)}`);
    lines.push(`  Why:     ${f.why}`);
    lines.push(`  May be fine if: ${f.falsePositive}`);
    lines.push(`  Fix:     ${f.remediation}`);
    lines.push(`  (${f.check}, ${f.cwe}, confidence ${f.confidence})`);
    lines.push("");
  }
  return lines.join("\n").trimEnd();
}

function count(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

export function formatJson(r: AuditResult): string {
  return JSON.stringify(r, null, 2);
}

const LEVEL: Record<Severity, "error" | "warning" | "note"> = { critical: "error", high: "error", medium: "warning", low: "note" };
/** GitHub code scanning ranks by this number. */
const SECURITY_SEVERITY: Record<Severity, string> = { critical: "9.5", high: "8.0", medium: "5.5", low: "2.0" };

export function formatSarif(r: AuditResult): string {
  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "mcp-config-audit",
              version: r.version,
              informationUri: "https://github.com/Gao2612/mcp-config-audit",
              rules: Object.entries(CHECKS).map(([id, c]) => ({
                id: `${c.rule}/${id}`,
                name: c.title,
                shortDescription: { text: c.title },
                fullDescription: { text: c.why },
                help: { text: `${c.remediation}\n\nMay be fine if: ${c.falsePositive}` },
                properties: { tags: ["security", "mcp", c.cwe], group: RULES.find((x) => x.id === c.rule)?.title }
              }))
            }
          },
          properties: { score: r.summary.score, grade: r.summary.grade, unread: r.unread },
          results: r.findings.map((f) => ({
            ruleId: `${f.ruleId}/${f.check}`,
            level: LEVEL[f.severity],
            message: { text: `${f.title}: ${printable(f.evidence)}. ${f.why} Fix: ${f.remediation}` },
            properties: { "security-severity": SECURITY_SEVERITY[f.severity], confidence: f.confidence, server: f.server, path: f.path },
            locations: [{ physicalLocation: { artifactLocation: { uri: encodeURI(f.file) }, region: { startLine: f.line, startColumn: f.column } } }]
          }))
        }
      ]
    },
    null,
    2
  );
}
