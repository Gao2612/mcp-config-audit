import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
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

export interface Entry {
  name: string;
  data: string | Buffer | object;
  stored?: boolean;
  method?: number;
  flags?: number;
}

const bytes = (data: Entry["data"]): Buffer => (Buffer.isBuffer(data) ? data : Buffer.from(typeof data === "string" ? data : JSON.stringify(data, null, 2)));

/** A zip archive, in which a name can come twice. */
export function zip(entries: Record<string, Entry["data"]> | Entry[]): Buffer {
  const list: Entry[] = Array.isArray(entries) ? entries : Object.entries(entries).map(([name, data]) => ({ name, data }));
  const body: Buffer[] = [];
  const index: Buffer[] = [];
  let at = 0;
  for (const e of list) {
    const raw = bytes(e.data);
    const packed = e.stored ? raw : zlib.deflateRawSync(raw);
    const name = Buffer.from(e.name);
    const head = Buffer.alloc(30);
    head.writeUInt32LE(0x04034b50, 0);
    head.writeUInt16LE(e.flags ?? 0, 6);
    head.writeUInt16LE(e.method ?? (e.stored ? 0 : 8), 8);
    head.writeUInt32LE(packed.length, 18);
    head.writeUInt32LE(raw.length, 22);
    head.writeUInt16LE(name.length, 26);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    head.copy(entry, 8, 6, 28);
    entry.writeUInt16LE(name.length, 28);
    entry.writeUInt32LE(at, 42);
    body.push(head, name, packed);
    index.push(entry, name);
    at += 30 + name.length + packed.length;
  }
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(list.length, 8);
  end.writeUInt16LE(list.length, 10);
  end.writeUInt32LE(Buffer.concat(index).length, 12);
  end.writeUInt32LE(at, 16);
  return Buffer.concat([...body, ...index, end]);
}
