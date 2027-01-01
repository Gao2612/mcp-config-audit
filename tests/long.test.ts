import assert from "node:assert/strict";
import test from "node:test";
import { auditFiles, checks, inTime, mcp } from "./helpers.js";

const MB = 1024 * 1024;
const many = (word: string, bytes: number): string[] => Array.from({ length: Math.floor(bytes / (word.length + 1)) }, () => word);

test("a start command of very many words is read to its end, in time", () => {
  for (const unit of ["A=b", "env", "exec", "sudo", "doas -u notes", "cmd /c", "sudo env A=b"]) {
    const words = many(unit, 0.3 * MB).join(" ").split(" ");
    const r = inTime(15_000, () => auditFiles(mcp({ command: words[0], args: [...words.slice(1), "notes-mcp", "--transport", "http", "--host", "0.0.0.0"] })));
    assert.deepEqual(r.unread, [], unit);
    assert.ok(checks(r).includes("bind-all:high"), unit);
    assert.equal(checks(r).includes("runs-as-root:high"), /sudo|doas/.test(unit), unit);
  }
});

test("the same where a command stands in a Dockerfile, a Compose file, a script or a guide", () => {
  const line = `${many("A=b", 0.9 * MB).join(" ")} npx notes-mcp@1.2.3 --transport http --host 0.0.0.0`;
  const places = {
    Dockerfile: `FROM node:22\nENTRYPOINT ${line}\n`,
    "compose.yml": `services:\n  mcp:\n    image: a/notes-mcp:1.0.0\n    network_mode: host\n    command: ${line}\n`,
    "package.json": { name: "notes-mcp", dependencies: { "@modelcontextprotocol/sdk": "1.0.0" }, scripts: { start: line } },
    "README.md": `# Notes\n\n\`\`\`bash\n${line}\n\`\`\`\n`
  };
  for (const [name, content] of Object.entries(places)) {
    const r = inTime(15_000, () => auditFiles({ [name]: content }));
    assert.deepEqual(r.unread, [], name);
    assert.ok(checks(r).some((c) => /^(?:bind-all|no-auth-exposed)/.test(c)), `${name}: ${checks(r).join()}`);
  }
});

test("a command inside a command, over and over, is given up and said so", () => {
  const nested = (n: number): object => mcp({ command: "pwsh", args: [...many("-c pwsh", n * 8).join(" ").split(" "), "-c", "notes-mcp --transport http --host 0.0.0.0"] });
  const r = inTime(15_000, () => auditFiles(nested(50_000) as Record<string, object>));
  assert.match(r.unread[0]?.reason ?? "", /command inside a command/);
  assert.ok(checks(auditFiles(nested(3) as Record<string, object>)).includes("bind-all:high"));
});

test("a Dockerfile with very many settings in one instruction is read in time", () => {
  for (const word of ["ARG", "ENV", "LABEL"]) {
    const r = inTime(6000, () => auditFiles({ Dockerfile: `FROM node:22\n${word} ${"a=b ".repeat((1.9 * MB) / 4)}MCP_HOST=0.0.0.0 GITHUB_TOKEN=ghp_N7vUkfMDfbqv8akb3uvBib4rHU5rZwHzVkRM\nCMD ["npx","notes-mcp"]\n` }));
    assert.deepEqual(r.unread, [], word);
    assert.ok(checks(r).includes("secret-literal:high"), word);
  }
});
