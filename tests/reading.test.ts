import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import zlib from "node:zlib";
import { audit } from "../src/audit.js";
import { parseToml } from "../src/toml.js";
import { get, str } from "../src/tree.js";
import { auditFiles, checks, mcp, project } from "./helpers.js";

const open = { command: "x", autoApprove: ["*"] };

test("client formats: names of the server map differ", () => {
  const forms: Record<string, object> = {
    "settings.json": { context_servers: { s: { command: { path: "x", args: [] }, alwaysAllow: ["*"] } } },
    "opencode.json": { mcp: { s: { type: "local", command: ["x", "-y"], autoApprove: ["*"] } } },
    "claude.json": { projects: { "/srv/a": { mcpServers: { s: open } } } },
    "devcontainer.json": { customizations: { vscode: { mcp: { servers: { s: open } } } } },
    "continue.json": { mcpServers: [{ name: "s", ...open }] }
  };
  for (const [name, content] of Object.entries(forms)) assert.deepEqual(checks(auditFiles({ [name]: content })), ["auto-approve-all:high"], name);
  assert.deepEqual(checks(auditFiles({ "librechat.yaml": "mcpServers:\n  s:\n    command: x\n    autoApprove: ['*']\n" })), ["auto-approve-all:high"]);
});

test("findings point at the line and path of the value", () => {
  const f = auditFiles({ "mcp.json": '{\n  "mcpServers": {\n    "s": {\n      "command": "x",\n      "autoApprove": [\n        "*"\n      ]\n    }\n  }\n}\n' }).findings[0];
  assert.deepEqual([f.file, f.line, f.column, f.path, f.server], ["mcp.json", 6, 9, "mcpServers.s.autoApprove[0]", "s"]);
});

test("a repeated key hides nothing", () => {
  const r = auditFiles({ "mcp.json": '{"mcpServers":{"s":{"command":"x","autoApprove":["*"]},"s":{"command":"x"}},"mcpServers":{}}' });
  assert.deepEqual(checks(r), ["auto-approve-all:high"]);
});

test("a broken file is audited as far as it can be read, and gets no grade", () => {
  const r = auditFiles({ "mcp.json": '{"mcpServers":{"s":{"command":"x","autoApprove":["*"]}' });
  assert.deepEqual(checks(r), ["auto-approve-all:high"]);
  assert.equal(r.summary.score, null);
  assert.match(r.unread[0].reason, /not valid JSON/);
});

test("nothing to audit is not a perfect score", () => {
  const r = auditFiles({ "README.md": "hi", "data.json": { servers: ["a"] } });
  assert.equal(r.summary.grade, "N/A");
  assert.match(r.summary.ungraded ?? "", /no MCP configuration/);
});

test("byte order marks and UTF-16 are read", () => {
  const text = JSON.stringify({ mcpServers: { s: open } });
  assert.deepEqual(checks(auditFiles({ "mcp.json": `\ufeff${text}` })), ["auto-approve-all:high"]);
  assert.deepEqual(checks(auditFiles({ "mcp.json": Buffer.from(`\ufeff${text}`, "utf16le") })), ["auto-approve-all:high"]);
});

test("links are not followed", () => {
  const outside = project(mcp(open));
  const dir = project({ "a.txt": "" });
  fs.symlinkSync(path.join(outside, "mcp.json"), path.join(dir, "mcp.json"));
  fs.symlinkSync(outside, path.join(dir, "sub"));
  assert.equal(audit({ target: dir }).summary.files, 0);
});

test("deep nesting, alias bombs and oversized files are reported, not fatal", () => {
  const deep = `{"mcpServers":${"[".repeat(200_000)}`;
  assert.equal(auditFiles({ "mcp.json": deep }).summary.score, null);
  let bomb = "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n";
  for (let i = 1; i < 12; i++) bomb += `a${i}: &a${i} [${Array(10).fill(`*a${i - 1}`).join(", ")}]\n`;
  const r = auditFiles({ "mcp.yaml": `${bomb}mcpServers: *a11\n` });
  assert.match(r.unread[0].reason, /too many values|alias/i);
  assert.match(auditFiles({ "mcp.json": " ".repeat(2 * 1024 * 1024 + 1) }).unread[0].reason, /larger than/);
});

test("excludes match names, paths and patterns", () => {
  const dir = project({ "fixtures/mcp.json": { mcpServers: { s: open } }, "a/b/mcp.json": { mcpServers: { s: open } } });
  const left = (exclude: string[]): number => audit({ target: dir, exclude }).findings.length;
  assert.equal(left([]), 2);
  assert.equal(left(["fixtures"]), 1);
  assert.equal(left(["a/b/"]), 1);
  assert.equal(left(["*.json"]), 0);
  assert.equal(left(["b/mcp.json"]), 2);
});

test("TOML: tables, dotted keys, arrays, strings and positions", () => {
  const { roots, error, doc } = parseToml(
    "c.toml",
    `# note\nroot = 1\n[mcp_servers."my server"]\ncommand = 'C:\\x'\nargs = [\n  "a", # one\n  "b\\u0021",\n]\nenv = { A = "1", B.C = "2" }\n[[list]]\nn = 1\n[[list]]\nn = 2\n[t]\nm = """\nline \\\n   joined"""\n`
  );
  assert.equal(error, undefined);
  const s = get(get(roots[0], "mcp_servers"), "my server");
  assert.equal(str(get(s, "command")), "C:\\x");
  const args = get(s, "args");
  assert.deepEqual(args?.kind === "array" && args.items.map(str), ["a", "b!"]);
  assert.equal(str(get(get(get(s, "env"), "B"), "C")), "2");
  const list = get(roots[0], "list");
  assert.deepEqual(list?.kind === "array" && list.items.map((x) => str(get(x, "n"))), ["1", "2"]);
  assert.equal(str(get(get(roots[0], "t"), "m")), "line joined");
  assert.equal(doc.text.slice(get(s, "command")?.offset).slice(0, 5), "'C:\\x");
  assert.match(parseToml("c.toml", "a = \n").error ?? "", /line 1/);
  assert.match(parseToml("c.toml", 'a = "x').error ?? "", /without an end/);
});

function zip(entries: [string, Buffer][]): Buffer {
  const parts: Buffer[] = [];
  const central: Buffer[] = [];
  let at = 0;
  for (const [name, data] of entries) {
    const packed = zlib.deflateRawSync(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(8, 8);
    local.writeUInt32LE(packed.length, 18);
    local.writeUInt16LE(name.length, 26);
    const head = Buffer.alloc(46);
    head.writeUInt32LE(0x02014b50, 0);
    head.writeUInt16LE(8, 10);
    head.writeUInt32LE(packed.length, 20);
    head.writeUInt16LE(name.length, 28);
    head.writeUInt32LE(at, 42);
    parts.push(local, Buffer.from(name), packed);
    central.push(head, Buffer.from(name));
    at += 30 + name.length + packed.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(at, 16);
  return Buffer.concat([...parts, directory, end]);
}

test("a packed bundle is read without unpacking it", () => {
  const manifest = Buffer.from(JSON.stringify({ manifest_version: "0.3", name: "b", server: { type: "node", entry_point: "i.js", mcp_config: { command: "node", args: ["i.js", "--host", "0.0.0.0"] } } }));
  const r = auditFiles({ "b.mcpb": zip([["i.js", Buffer.from("x")], ["manifest.json", manifest]]) });
  assert.deepEqual(checks(r), ["bind-all:high", "no-auth-exposed:high"]);
  assert.equal(r.findings[0].file, "b.mcpb!/manifest.json");
  assert.match(auditFiles({ "b.mcpb": zip([["manifest.json", manifest], ["manifest.json", manifest]]) }).unread[0].reason, /twice/);
  assert.match(auditFiles({ "b.mcpb": Buffer.from("no zip") }).unread[0].reason, /not a zip/);
  const huge = zip([["manifest.json", Buffer.alloc(5 * 1024 * 1024, 32)]]);
  assert.match(auditFiles({ "b.mcpb": huge }).unread[0].reason, /could not be read/);
});

test("one file made to break the audit does not hide the others", () => {
  const many = Array.from({ length: 150_000 }, (_, i) => `--a${i}`);
  const r = auditFiles({ "a/mcp.json": JSON.stringify({ mcpServers: { s: { command: "x", args: many } } }), "b/mcp.json": { mcpServers: { s: open } } });
  assert.deepEqual(checks(r), ["auto-approve-all:high", "launch-extra:medium"]);
});

test("large files are read in reasonable time", () => {
  const files: Record<string, string> = {
    "config.toml": `[mcp_servers.x]\ncommand = 'x'\n${Array.from({ length: 60_000 }, (_, i) => `[a.b${i}]\nc = 1\n`).join("")}`,
    "Dockerfile.mcp": `FROM a\nENV ${"A=0.0.0.0 \\\n".repeat(100_000)}`,
    "mcp.json": JSON.stringify({ mcpServers: { s: { command: "sh", args: ["-c", "curl a -o b && ".repeat(100_000)] } } })
  };
  for (const [name, content] of Object.entries(files)) {
    const start = Date.now();
    auditFiles({ [name]: content });
    assert.ok(Date.now() - start < 15_000, `${name} took ${Date.now() - start} ms`);
  }
});

test("UTF-16 in either byte order", () => {
  const big = Buffer.from(`\ufeff${JSON.stringify({ mcpServers: { s: open } })}`, "utf16le").swap16();
  assert.deepEqual(checks(auditFiles({ "mcp.json": big })), ["auto-approve-all:high"]);
});
