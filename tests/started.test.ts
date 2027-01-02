import assert from "node:assert/strict";
import test from "node:test";
import { auditFiles, checks, mcp } from "./helpers.js";

const LINE = "npx -y notes-mcp@1.2.3 --transport http --host 0.0.0.0";
const OPEN = ["bind-all:high", "no-auth-exposed:high"];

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
