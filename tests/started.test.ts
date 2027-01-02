import assert from "node:assert/strict";
import test from "node:test";
import { auditFiles, checks, mcp } from "./helpers.js";

const LINE = "npx -y notes-mcp@1.2.3 --transport http --host 0.0.0.0";
const OPEN = ["bind-all:high", "no-auth-exposed:high"];
const KEY = "ghp_N7vUkfMDfbqv8akb3uvBib4rHU5rZwHzVkRM";

const run = (...words: string[]) => auditFiles(mcp({ command: words[0], args: words.slice(1) }));
const found = (...words: string[]): string[] => checks(run(...words));

test("many evals in a row are one, and what is too deep is said without losing what was read", () => {
  const evals = run("sh", "-c", `${"eval ".repeat(40)}${LINE}`);
  assert.deepEqual([checks(evals), evals.unread, evals.summary.score], [OPEN, [], 60]);
  const nested = (line: string): ReturnType<typeof run> => run(...Array.from({ length: 12 }, () => ["pwsh", "-c"]).flat(), line);
  const deep = nested(LINE);
  assert.deepEqual([checks(deep), deep.unread.length, deep.summary.score], [OPEN, 1, null]);
  assert.match(deep.unread[0].reason, /command inside a command, more than 10 deep/);
  assert.deepEqual(checks(nested(`sudo ${LINE}`)), [...OPEN, "runs-as-root:high"]);
  // Nothing to report there is no reason to give a score.
  const quiet = nested("npx -y notes-mcp@1.2.3");
  assert.deepEqual([checks(quiet), quiet.unread.length, quiet.summary.score], [[], 1, null]);
  // The server beside it is still reported.
  const two = auditFiles({ "mcp.json": { mcpServers: { a: { command: "pwsh", args: [...Array.from({ length: 12 }, () => ["-c", "pwsh"]).flat(), "-c", "x"] }, b: { command: "sh", args: ["-c", LINE] } } } });
  assert.deepEqual(two.findings.map((f) => `${f.server} ${f.check}`).sort(), ["b bind-all", "b no-auth-exposed"]);
  assert.deepEqual(checks(run("sh", "-c", `${"eval ".repeat(40)}npx -y notes-mcp@1.2.3`)), []);
});

test("what $( … ) and backticks run is read", () => {
  for (const line of [`echo $(${LINE})`, `echo \`${LINE}\``, `echo "ready: $(${LINE})"`, `cat <(${LINE})`, `tee >(${LINE})`, `echo $(echo $(${LINE}))`, `A=$(${LINE}) node server.js`, `echo $(echo ')'; ${LINE})`]) {
    assert.deepEqual(found("sh", "-c", line), OPEN, line);
    assert.ok(checks(auditFiles({ Dockerfile: `FROM node:22\nCMD ${line} # notes-mcp\n` })).some((c) => c.startsWith("bind-all")), line);
  }
  assert.deepEqual(found("sh", "-c", `echo $(sudo ${LINE})`), [...OPEN, "runs-as-root:high"]);
  const key = run("sh", "-c", `npx -y notes-mcp@1.2.3 --name $(notes-login --api-key ${KEY})`);
  assert.deepEqual(checks(key), ["secret-literal:high"]);
  assert.ok(!JSON.stringify(key).includes(KEY));
});

test("text in single quotes, and what only fills in a value, is no server", () => {
  for (const line of [
    `echo '$(${LINE})'`, `echo '\`${LINE}\`'`, `echo \\$\\(${LINE.replace("0.0.0.0", "127.0.0.1")}\\)`,
    "node server.js --root $(pwd)", "node server.js --port $((8000 + 1))", "node server.js --name $(cat /etc/hostname)", "MCP_AUTH_TOKEN=$(openssl rand -hex 32) node server.js",
    "node server.js --dir $(dirname $(readlink -f /usr/bin/node))", "node server.js --since `date -d / +%s`", "node server.js --note \"$(ls / | wc -l)\""
  ]) assert.deepEqual(found("sh", "-c", line), [], line);
  // No shell reads this one.
  assert.deepEqual(found("node", "server.js", "--note", `$(${LINE})`), []);
});
