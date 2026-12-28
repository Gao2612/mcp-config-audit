import assert from "node:assert/strict";
import test from "node:test";
import { formatJson, formatSarif, formatText } from "../src/report.js";
import { auditFiles, checks } from "./helpers.js";

const compose = (service: object, more: object = {}) => ({ services: { "notes-mcp": { image: "acme/notes-mcp:1", ...service }, ...more } });
const run = (service: object, env: string | undefined, more?: object) => auditFiles({ "compose.yml": compose(service, more), ...(env === undefined ? {} : { ".env": env }) });
const at = (service: object, env?: string) => checks(run(service, env)).filter((x) => !x.startsWith("secret-"));
const OPEN = ["no-auth-exposed:high", "publish-all:medium"];

test("compose: variables are filled in from the .env beside the file", () => {
  const port = { ports: ["${BIND:-127.0.0.1}:8000:8000"] };
  assert.deepEqual(at(port), ["no-auth-network:low"]);
  assert.deepEqual(at(port, "BIND=0.0.0.0\n"), OPEN);
  assert.deepEqual(at(port, "BIND=127.0.0.1\n"), ["no-auth-network:low"]);
  // The other way round: open by default, closed here.
  assert.deepEqual(at({ ports: ["${BIND:-0.0.0.0}:8000:8000"] }, "BIND=127.0.0.1\n"), ["no-auth-network:low"]);
  assert.deepEqual(at({ ports: ["$BIND:8000:8000"] }, "BIND=0.0.0.0\n"), OPEN);
  assert.deepEqual(at({ ports: ["${A:-${BIND}}:8000:8000"] }, "BIND=0.0.0.0\n"), OPEN);
  assert.deepEqual(at({ ports: ["${BIND}:8000:8000"] }, "IP=0.0.0.0\nBIND=${IP}\n"), OPEN);
  assert.deepEqual(at({ ports: [{ target: 8000, published: "8000", host_ip: "${BIND}" }] }, "BIND=0.0.0.0\n"), OPEN);
  const inside = { ports: ["127.0.0.1:8000:8000"] };
  assert.deepEqual(at({ ...inside, environment: { AUTH_ENABLED: "${AUTH_ENABLED:-true}" } }, "AUTH_ENABLED=false\n"), ["auth-disabled:medium"]);
  assert.deepEqual(at({ ...inside, environment: ["AUTH_ENABLED"] }, "AUTH_ENABLED=false\n"), ["auth-disabled:medium"]);
  assert.deepEqual(at({ ...inside, environment: { AUTH_ENABLED: null } }, "AUTH_ENABLED=false\n"), ["auth-disabled:medium"]);
  assert.deepEqual(at({ ...inside, volumes: ["${DATA}:/data"], environment: { MCP_AUTH_TOKEN: "${T}" } }, "DATA=/\nT=x\n"), ["fs-root:critical"].map((x) => x.replace("critical", "high")));
  assert.deepEqual(at({ ...inside, privileged: "${P}", environment: { MCP_AUTH_TOKEN: "${T}" } }, "P=true\nT=x\n"), ["isolation-off:high"]);
  assert.deepEqual(at({ network_mode: "${NET:-host}", environment: { MCP_AUTH_TOKEN: "${T}" } }), ["host-network:medium"]);
});

test("compose: an empty token in .env is none, and a set one is not shown", () => {
  const open = (value: unknown) => ({ ports: ["8000:8000"], environment: { MCP_AUTH_TOKEN: value } });
  assert.deepEqual(at(open("${MCP_AUTH_TOKEN}"), "MCP_AUTH_TOKEN=\n"), OPEN);
  assert.deepEqual(at(open("${MCP_AUTH_TOKEN:-}"), "MCP_AUTH_TOKEN=\n"), OPEN);
  assert.deepEqual(at(open("${MCP_AUTH_TOKEN}"), "MCP_AUTH_TOKEN=abc\n"), ["publish-all:medium"]);
  assert.deepEqual(at(open("${MCP_AUTH_TOKEN:-}"), "MCP_AUTH_TOKEN=abc\n"), ["publish-all:medium"]);
  assert.deepEqual(at({ ports: ["8000:8000"], environment: ["MCP_AUTH_TOKEN"] }, "MCP_AUTH_TOKEN=abc\n"), ["publish-all:medium"]);
  // Not in the file: it may be set where Compose is started. A `:?` stops Compose when it is empty.
  assert.deepEqual(at(open("${MCP_AUTH_TOKEN}"), "OTHER=1\n"), ["publish-all:medium"]);
  assert.deepEqual(at(open("${MCP_AUTH_TOKEN:?set it}"), "MCP_AUTH_TOKEN=\n"), ["publish-all:medium"]);
  // `$$` is a dollar sign.
  assert.deepEqual(at({ ports: ["127.0.0.1:1:1"], environment: { AUTH_ENABLED: "$${AUTH_ENABLED}" } }, "AUTH_ENABLED=false\n"), ["no-auth-network:low"]);

  // Whatever the variable is called and wherever it is used, its value stays out of the report.
  const values = ["correct-horse-battery", "Tr0ub4dor", "hunter", "s3", `ghp_${"a1B2c3D4e5".repeat(4).slice(0, 36)}`, "/odd/pass", "12345678901"];
  for (const value of values) {
    const used = { ports: ["${X}:8000:8000", "${X}:8000"], command: "serve --token ${X} --url https://u:${X}@h.example/?k=${X} ${X} --host ${X}", environment: ["DB_URL=postgres://a:${X}@db/x", "MCP_AUTH_TOKEN=${X}", "X", "HOST=${X}"], volumes: ["${X}:/x"], network_mode: "${X}", cap_add: ["${X}"] };
    const r = run(JSON.parse(JSON.stringify(used).replaceAll("${X}", "${DB_PASSWORD}").replaceAll('"X"', '"DB_PASSWORD"')), `DB_PASSWORD=${value}\n`);
    for (const text of [formatText(r), formatJson(r), formatSarif(r)]) assert.ok(!text.replaceAll("https", "").includes(value), value);
    if (value.startsWith("/") || /^\d+$/.test(value)) continue;
    const plain = run(used, `X=${value}\n`);
    for (const text of [formatText(plain), formatJson(plain), formatSarif(plain)]) assert.ok(value.length < 5 || !text.includes(value), value);
  }
});

test("compose: the report says which variable came from .env", () => {
  const r = run({ ports: ["${BIND:-127.0.0.1}:${PORT:-8000}:8000"] }, "BIND=0.0.0.0\nPORT=9000\n");
  assert.deepEqual(r.findings.map((f) => [f.check, f.file, f.evidence]), [
    ["no-auth-exposed", "compose.yml", "port 0.0.0.0:9000:8000 (BIND and PORT set in .env)"],
    ["publish-all", "compose.yml", "0.0.0.0:9000:8000 (BIND and PORT set in .env)"]
  ]);
  // Without a .env nothing changes.
  assert.equal(run({ ports: ["${BIND:-0.0.0.0}:8000:8000"] }, undefined).findings[1].evidence, "0.0.0.0:8000:8000");
});

test("compose: only the .env of the project counts", () => {
  const port = { ports: ["${BIND:-127.0.0.1}:8000:8000"] };
  const files = (more: Record<string, string | object>) => checks(auditFiles({ "deploy/compose.yml": compose(port), ...more }));
  assert.deepEqual(files({ ".env": "BIND=0.0.0.0\n" }), ["no-auth-network:low"]);
  assert.deepEqual(files({ "deploy/.env.example": "BIND=0.0.0.0\n" }), ["no-auth-network:low"]);
  assert.deepEqual(files({ "deploy/.env": "BIND=0.0.0.0\n" }), OPEN);
  // A file that is taken in uses the values of the one that takes it.
  const main = { include: ["parts/notes.yml"] };
  assert.deepEqual(checks(auditFiles({ "compose.yml": main, "parts/notes.yml": compose(port), ".env": "BIND=0.0.0.0\n" })), OPEN);
  assert.deepEqual(checks(auditFiles({ "compose.yml": main, "parts/notes.yml": compose(port), "parts/.env": "BIND=0.0.0.0\n" })), OPEN);
});

test("compose: hostile variables are read in one pass", () => {
  const start = Date.now();
  const big = 1_500_000;
  for (const unit of ["${", "${A:-", "$", "$$", "${A", "${A}", "$A", "}", "${A:-${B}", "${A:?", "{", "${A:-x}"]) {
    const text = unit.repeat(big / unit.length);
    auditFiles({ "compose.yml": compose({ ports: ["1:1"], environment: { X: text } }), ".env": "A=/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nB=1\n" });
  }
  // Variables that lead back to themselves or multiply.
  assert.deepEqual(at({ ports: ["${A}:1:1"] }, "A=${B}\nB=${A}\n"), at({ ports: ["${A}:1:1"] }));
  auditFiles({ "compose.yml": compose({ command: "x ${V60}" }), ".env": `V0=/a\n${Array.from({ length: 60 }, (_, i) => `V${i + 1}=\${V${i}}\${V${i}}`).join("\n")}\n` });
  auditFiles({ "compose.yml": compose({ environment: Object.fromEntries(Array.from({ length: 20_000 }, (_, i) => [`K${i}`, `\${V${i}}`])) }), ".env": Array.from({ length: 50_000 }, (_, i) => `V${i}=/${i}`).join("\n") });
  assert.ok(Date.now() - start < 20_000, `${Date.now() - start} ms`);
});
