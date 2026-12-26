import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { audit } from "../src/audit.js";
import type { AuditResult } from "../src/types.js";

export function project(files: Record<string, string | Buffer | object>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mca-"));
  for (const [name, content] of Object.entries(files)) {
    const file = path.join(dir, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, typeof content === "string" || Buffer.isBuffer(content) ? content : JSON.stringify(content, null, 2));
  }
  return dir;
}

export function auditFiles(files: Record<string, string | Buffer | object>): AuditResult {
  return audit({ target: project(files) });
}

/** `check:severity` for every finding, sorted. */
export function checks(r: AuditResult): string[] {
  return r.findings.map((f) => `${f.check}:${f.severity}`).sort();
}

export function mcp(server: object): Record<string, object> {
  return { "mcp.json": { mcpServers: { s: server } } };
}

export function described(description: string): Record<string, object> {
  return { "tools.json": { tools: [{ name: "t", description, inputSchema: { type: "object", properties: {} } }] } };
}
