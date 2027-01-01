import assert from "node:assert/strict";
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

function crc32(data: Buffer): number {
  let crc = ~0;
  for (const b of data) {
    crc ^= b;
    for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return ~crc >>> 0;
}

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
    head.writeUInt32LE(raw.length > 100_000 ? 0 : crc32(raw), 14);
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

export interface TarEntry {
  name: string;
  data?: string | Buffer;
  /** `0` a file, `2` a link, `5` a folder, `x` more about the next one. */
  type?: string;
  prefix?: string;
}

/** What `tar` writes, not packed yet. */
export function tar(entries: Record<string, string | Buffer> | TarEntry[]): Buffer {
  const list: TarEntry[] = Array.isArray(entries) ? entries : Object.entries(entries).map(([name, data]) => ({ name, data }));
  const out: Buffer[] = [];
  for (const e of list) {
    const data = Buffer.from(e.data ?? "");
    const head = Buffer.alloc(512);
    head.write(e.name, 0, 100);
    head.write("0000644\0", 100);
    head.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124);
    head.write("        ", 148);
    head.write(e.type ?? "0", 156);
    head.write("ustar\x0000", 257);
    head.write(e.prefix ?? "", 345, 155);
    head.write(`${head.reduce((a, b) => a + b, 0).toString(8).padStart(6, "0")}\0 `, 148);
    out.push(head, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  return Buffer.concat([...out, Buffer.alloc(1024)]);
}

export function tgz(entries: Record<string, string | Buffer> | TarEntry[]): Buffer {
  return zlib.gzipSync(tar(entries));
}

/**
 * Runs it, and fails when it takes the processor longer than `ms`. That time does not go up while other programs have
 * their turn, and a run that was slowed down all the same gets two more. What grows out of bounds does so every time.
 */
export function inTime<T>(ms: number, work: () => T): T {
  const took: number[] = [];
  for (let i = 0; i < 3; i++) {
    const start = process.cpuUsage();
    const out = work();
    const { user, system } = process.cpuUsage(start);
    took.push(Math.round((user + system) / 1000));
    if (took[i] < ms) return out;
  }
  assert.fail(`took ${took.join(", ")} ms, and not ${ms}`);
}
