import assert from "node:assert/strict";
import test from "node:test";
import { auditFiles, checks, inTime, mcp } from "./helpers.js";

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

test("programs that are given whole command lines start what is in them", () => {
  for (const words of [
    ["npx", "concurrently", LINE, "tsc -w"], ["npx", "-y", "concurrently@9.1.0", "--kill-others", "tsc -w", LINE], ["conc", "-n", "a,b", "tsc -w", LINE],
    ["npx", "nodemon", "--watch", "src", "--exec", LINE], ["nodemon", "-x", LINE], ["nodemon", `--exec=${LINE}`], ["sh", "-c", `npx concurrently "tsc -w" "${LINE}"`]
  ]) assert.deepEqual(found(...words), OPEN, words.join(" "));
  assert.deepEqual(found("npx", "concurrently", "tsc -w", "npx -y @modelcontextprotocol/server-filesystem@2026.1.1 /"), ["fs-root:high"]);
  const key = run("npx", "nodemon", "--exec", `notes-mcp --api-key ${KEY}`);
  assert.deepEqual(checks(key), ["secret-literal:high"]);
  assert.ok(!JSON.stringify(key).includes(KEY));
  for (const words of [
    ["npx", "concurrently", "tsc -w", "npx -y notes-mcp@1.2.3 --transport http --host 127.0.0.1 --token x"], ["npx", "nodemon", "--exec", "node server.js"],
    // Text for a program that runs nothing.
    ["node", "server.js", "--exec", LINE], ["node", "server.js", "--note", LINE]
  ]) assert.deepEqual(found(...words).filter((c) => !c.endsWith(":low")), [], words.join(" "));
});

test("one program that keeps to stdio hides nothing of the one beside it", () => {
  for (const line of ["a-mcp --stdio & b-mcp --host 0.0.0.0", "b-mcp --host 0.0.0.0 & a-mcp --transport stdio", `npx concurrently "a-mcp --stdio" "b-mcp --host 0.0.0.0"`]) assert.deepEqual(found("sh", "-c", line), OPEN, line);
  for (const line of ["a-mcp --stdio --host 0.0.0.0", "cd /srv && a-mcp --stdio --host 0.0.0.0", "a-mcp --stdio & b-mcp --host 127.0.0.1"]) assert.deepEqual(found("sh", "-c", line).filter((c) => !c.endsWith(":low")), [], line);
});

test("supergateway opens a stdio server to everyone unless it is told not to", () => {
  const gateway = (...args: string[]): string[] => found("npx", "-y", "supergateway@3.4.0", ...args);
  const server = "npx -y notes-mcp@1.2.3";
  for (const args of [["--stdio", server], [`--stdio=${server}`], ["--stdio", "notes-mcp", "--port", "9000"], ["--stdio", server, "--outputTransport", "streamableHttp"], ["--stdio", server, "--host", "0.0.0.0"]]) assert.deepEqual(gateway(...args), OPEN, args.join(" "));
  // What the server inside is told says nothing about the gateway.
  for (const inner of ["--stdio", "--transport stdio", "--host 127.0.0.1", "--api-key x"]) assert.deepEqual(gateway("--stdio", `${server} ${inner}`), OPEN, inner);
  for (const args of [["--host", "127.0.0.1"], ["--host", "localhost"], ["--outputTransport", "stdio"]]) assert.deepEqual(gateway("--stdio", server, ...args).filter((c) => !c.endsWith(":low")), [], args.join(" "));
  // An address that only the server inside is told is not where others get in.
  assert.deepEqual(gateway("--stdio", `${server} --host 0.0.0.0`, "--host", "127.0.0.1").filter((c) => !c.endsWith(":low")), []);
  for (const args of [["--apiKey", "${KEY}"], ["--apiKeyFile", "/run/secrets/key"], ["--jwtIssuer", "https://login.example.com"]]) assert.ok(!gateway("--stdio", server, ...args).some((c) => c.startsWith("no-auth")), args.join(" "));
  // What the server inside can do is open to whoever reaches the gateway.
  assert.deepEqual(gateway("--host", "127.0.0.1", "--stdio", "npx -y @modelcontextprotocol/server-filesystem@2026.1.1 /").filter((c) => !c.endsWith(":low")), ["fs-root:high"]);
  assert.deepEqual(gateway("--host", "127.0.0.1", "--stdio", `notes-mcp --token ${KEY}`).filter((c) => !c.endsWith(":low")), ["secret-literal:high"]);
  // Towards a remote server it is a client.
  for (const args of [["--sse", "https://mcp.example.com/sse"], ["--streamableHttp", "https://mcp.example.com/mcp"]]) assert.deepEqual(gateway(...args), [], args.join(" "));
});

test("very many lines inside one command are read in time", () => {
  for (const line of ["a --stdio & b --host 0.0.0.0 & ".repeat(20_000), "$(".repeat(50_000), "`".repeat(50_001), "echo $(a) ".repeat(20_000), `echo ${"$(x ".repeat(2_000)}${")".repeat(2_000)}`, "'".repeat(50_001), `${"\"$(a)\" ".repeat(20_000)}`, "eval ".repeat(50_000)])
    inTime(20_000, () => run("sh", "-c", line));
  inTime(20_000, () => run("npx", "concurrently", ...Array.from({ length: 20_000 }, (_, i) => `a ${i}`)));
  inTime(20_000, () => run("npx", "supergateway", ...Array.from({ length: 20_000 }, () => ["--stdio", "a b"]).flat()));
});
