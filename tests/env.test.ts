import assert from "node:assert/strict";
import test from "node:test";
import { isEnvFile, readEnv } from "../src/env.js";
import { makeDoc } from "../src/tree.js";
import { auditFiles, checks } from "./helpers.js";

const SDK = { "package.json": { name: "notes", dependencies: { "@modelcontextprotocol/sdk": "1.0.0" } } };
const env = (text: string, name = ".env.example") => auditFiles({ ...SDK, [name]: text });
// Put together here, so that no scanner takes it for a real one.
const KEY = `ghp_${"a1B2c3D4e5".repeat(4).slice(0, 36)}`;
const compose = (extra = "") => ({ "compose.yml": `services:\n  notes-mcp:\n    image: acme/notes-mcp\n    ports: ['8000:8000']\n${extra}` });

test("env files: unsafe defaults in a file to copy are reported", () => {
  assert.deepEqual(checks(env("HOST=0.0.0.0\nPORT=8000\n")), ["no-auth-exposed:medium"]);
  assert.deepEqual(checks(env("export MCP_HOST='0.0.0.0' # every interface\n")), ["no-auth-exposed:medium"]);
  assert.deepEqual(checks(env("AUTH_ENABLED=false\n")), ["auth-disabled:medium"]);
  assert.deepEqual(checks(env("CORS_ORIGINS=*\n")), ["cors-any:medium"]);
  assert.deepEqual(checks(env("NODE_TLS_REJECT_UNAUTHORIZED=0\n")), ["tls-verify-off:medium"]);
  assert.deepEqual(checks(env(`GITHUB_TOKEN=${KEY}\n`)), ["secret-literal:high"]);
  const r = env("# The server\n\nPORT=8000\n  HOST=0.0.0.0\nMCP_AUTH_TOKEN=\n");
  assert.deepEqual(r.findings.map((f) => [f.file, f.line, f.column, f.evidence]), [[".env.example", 4, 3, "HOST=0.0.0.0; MCP_AUTH_TOKEN is empty"]]);
  assert.match(env("HOST=0.0.0.0\n# MCP_AUTH_TOKEN=\n").findings[0].evidence, /MCP_AUTH_TOKEN is commented out/);
});

test("env files: ordinary ones are left alone", () => {
  for (const text of [
    "HOST=127.0.0.1\nMCP_TRANSPORT=http\n",
    "HOST=0.0.0.0\nMCP_TRANSPORT=stdio\n",
    "# HOST=0.0.0.0\n",
    "DB_HOST=0.0.0.0\nREDIS_HOST=redis\n",
    "API_KEY=your-api-key\nGITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxx\nDB_PASSWORD=password\n",
    // A database on this machine, and the fixed key of a local service.
    "DATABASE_URL=postgres://notes:notesapp@127.0.0.1:5432/notes\nJIRA_DB_PASSWORD=jirapassword\n",
    "SUPABASE_URL=http://127.0.0.1:54321\nSUPABASE_SECRET_KEY=q7Zt2LmX9vKc4RbN8sWdP3\n",
    // The cookie has to be readable for the check to work, and callers need no certificate of their own.
    "CSRF_COOKIE_HTTPONLY=false\n",
    "MCP_SSL_KEYFILE=certs/key.pem\nMCP_SSL_CERT_REQS=0\n"
  ]) assert.deepEqual(checks(env(text)), [], text);
  // With a token it is a hint, and so it is where a sign-in may be on by default.
  assert.deepEqual(checks(env("HOST=0.0.0.0\nMCP_AUTH_TOKEN=<your token>\n")), ["bind-all:low"]);
  assert.ok(checks(env("HOST=0.0.0.0\n# AUTH_REQUIRED=true\n")).includes("no-auth-exposed:low"));
  // The real thing next to them is still reported.
  assert.deepEqual(checks(env("CSRF_ENABLED=false\n")), ["csrf-off:medium"]);
  assert.deepEqual(checks(env("REDIS_SSL_CERT_REQS=none\n")), ["tls-verify-off:medium"]);
  assert.deepEqual(checks(env("SUPABASE_URL=https://acme.example\nSUPABASE_SECRET_KEY=q7Zt2LmX9vKc4RbN8sWdP3\n")), ["secret-literal:medium"]);
});

test("env files: in another project only what is named after MCP counts, and they alone give no grade", () => {
  assert.equal(auditFiles({ ".env.example": "HOST=0.0.0.0\nAUTH_ENABLED=false\n" }).summary.files, 0);
  assert.deepEqual(checks(auditFiles({ ".env.example": "HOST=0.0.0.0\nMCP_HOST=0.0.0.0\n" })), ["no-auth-exposed:medium"]);
  const alone = env("PORT=8000\n");
  assert.equal(alone.summary.grade, "N/A");
  assert.match(alone.summary.ungraded ?? "", /only env files were found/);
});

test("env files: a credential belongs in one that Git leaves out, and nowhere else", () => {
  const secret = `GITHUB_TOKEN=${KEY}\n`;
  const at = (files: Record<string, string>) => checks(auditFiles({ ...SDK, ".git/HEAD": "ref: refs/heads/main\n", ...files }));
  assert.deepEqual(at({ ".env": secret }), ["secret-literal:high"]);
  // A copy without its repository, such as a published package, has been handed on already.
  assert.deepEqual(checks(auditFiles({ ...SDK, ".env": secret, ".gitignore": ".env\n" })), ["secret-literal:high"]);
  assert.deepEqual(checks(auditFiles({ ...SDK, ".env": secret, ".gitignore": ".env\n", ".git/x": "" })), ["secret-literal:high"]);
  for (const rules of [".env\n", ".env*\n!.env.example\n", "/.env\n", "**/.env\n", "*.env\n"]) assert.deepEqual(at({ ".env": secret, ".gitignore": rules }), [], rules);
  for (const rules of ["node_modules\n", ".env\n!.env\n", "# .env\n", "config/.env\n"]) assert.deepEqual(at({ ".env": secret, ".gitignore": rules }), ["secret-literal:high"], rules);
  assert.deepEqual(at({ "secrets/.env": secret, ".gitignore": "secrets/\n" }), []);
  // Ignored later, but already in the repository.
  const entry = Buffer.concat([Buffer.alloc(60), Buffer.from([0, 4]), Buffer.from(".env\0\0\0\0")]);
  const other = Buffer.concat([Buffer.alloc(60), Buffer.from([0, 9]), Buffer.from("test/.env\0")]);
  const held = (index: Buffer) => checks(auditFiles({ ...SDK, ".env": secret, ".gitignore": ".env\n", ".git/HEAD": "ref: refs/heads/main\n", ".git/index": index }));
  assert.deepEqual(held(entry), ["secret-literal:high"]);
  assert.deepEqual(held(other), []);
  // Being ignored does not close a port.
  assert.deepEqual(at({ ".env": "HOST=0.0.0.0\n", ".gitignore": ".env\n" }), ["no-auth-exposed:medium"]);
});

test("env files: what a server is started with is read together with the rest", () => {
  const at = (extra: string, files: Record<string, string>) => checks(auditFiles({ ...compose(extra), ...files }));
  const use = "    env_file: .env\n";
  // Not here: it may hold the token.
  assert.ok(at(use, {}).includes("no-auth-exposed:low"));
  // Here, and it holds none.
  assert.ok(at(use, { ".env": "LOG_LEVEL=info\n" }).includes("no-auth-exposed:high"));
  assert.ok(at(use, { ".env": "MCP_AUTH_TOKEN=\n" }).includes("no-auth-exposed:high"));
  assert.ok(at(use, { ".env": "GITHUB_HTTP_AUTH_TOKEN=${T}\n" }).includes("no-auth-exposed:high"));
  assert.ok(!at(use, { ".env": "MCP_AUTH_TOKEN=${T}\n" }).some((c) => c.startsWith("no-auth-exposed")));
  assert.ok(at(use, { ".env": "MCP_AUTH_TOKEN=${T}\nAUTH_ENABLED=false\n" }).includes("auth-disabled:high"));
  // A later file wins, and the service itself wins over both.
  const both = "    env_file: [a.env, { path: b.env, required: false }]\n";
  assert.ok(at(both, { "a.env": "AUTH_ENABLED=false\n", "b.env": "AUTH_ENABLED=true\n" }).every((c) => !/auth-/.test(c)));
  assert.ok(at(both, { "a.env": "AUTH_ENABLED=true\n", "b.env": "AUTH_ENABLED=false\n" }).includes("auth-disabled:high"));
  assert.ok(!at(`${both}    environment:\n      AUTH_ENABLED: "true"\n`, { "a.env": "", "b.env": "AUTH_ENABLED=false\n" }).some((c) => /auth-/.test(c)));
  // The finding points into the env file.
  const f = auditFiles({ ...compose(use), ".env": "A=1\nAUTH_ENABLED=false\n" }).findings.find((x) => x.check === "auth-disabled");
  assert.deepEqual([f?.file, f?.line], [".env", 2]);
  // Nothing outside the folder is read.
  assert.ok(at("    env_file: ../../../../etc/hostname\n", {}).includes("no-auth-exposed:low"));

  const vscode = (file: string) => checks(auditFiles({ ".vscode/mcp.json": { servers: { notes: { command: "notes", args: ["--transport", "http"], envFile: "${workspaceFolder}/.env" } } }, ".env": file }));
  assert.ok(vscode("HOST=0.0.0.0\n").includes("no-auth-exposed:high"));
  assert.deepEqual(vscode("HOST=127.0.0.1\n"), ["no-auth-network:low"]);
  const script = (file: string) => checks(auditFiles({ "package.json": { ...SDK["package.json"], scripts: { start: "node --env-file=.env dist/index.js" } }, ".env": file }));
  assert.ok(script("HOST=0.0.0.0\n").includes("no-auth-exposed:medium"));
  assert.deepEqual(script("HOST=127.0.0.1\n"), []);
});

test("env files: one that is named on the command line and is not here takes nothing off", () => {
  const start = (args: string[], files = {}) => auditFiles({ "mcp.json": { mcpServers: { notes: { command: "node", args: [...args, "server.js", "--host", "0.0.0.0"] } } }, ...files });
  const open = ["bind-all:high", "no-auth-exposed:high"];
  assert.deepEqual(checks(start([])), open);
  for (const args of [["--env-file=.env"], ["--env-file", "missing.env"], ["--env-file-if-exists=.env"], ["--env-file=/etc/notes.env"], ["--env-file=../.env"]]) {
    const r = start(args);
    assert.deepEqual(checks(r), open, args.join(" "));
    assert.match(r.findings.find((f) => f.check === "no-auth-exposed")!.evidence, /env, which was not found here, may hold the token/);
  }
  // One that is here decides, but not by what it has commented out.
  assert.deepEqual(checks(start(["--env-file=.env"], { ".env": "MCP_AUTH_TOKEN=${T}\n" })), ["bind-all:medium"]);
  assert.deepEqual(checks(start(["--env-file=.env"], { ".env": "# AUTH_REQUIRED=true\n" })), open);
  // A Compose file says where its settings are, and that stays a hint.
  assert.ok(checks(auditFiles(compose("    env_file: .env\n"))).includes("no-auth-exposed:low"));
});

test("env files are read the way dotenv does it", () => {
  const read = (text: string) => readEnv(makeDoc(".env", text)).set.map((x) => [x.name, x.value]);
  assert.deepEqual(read("\ufeffA=1\r\n export B = two words # note\nC=\"x # y\"\nD='a\nb'\nE=\nF=a#b\nnot a line\nA=2"), [["B", "two words"], ["C", "x # y"], ["D", "a\nb"], ["E", ""], ["F", "a#b"], ["A", "2"]]);
  assert.deepEqual([".env", ".env.example", ".env.local", "server.env", "env.sample", ".env.vault", ".environment", "env.ts", ".env.d.ts"].map(isEnvFile), [true, true, true, true, true, false, false, false, false]);
  const start = Date.now();
  for (const text of ["A='", "A=\"\\", "#A=", "A = ", "\n", " "]) readEnv(makeDoc(".env", text.repeat(300_000)));
  auditFiles({ ...SDK, ".env": `K=${KEY}`, ".gitignore": `${"*a".repeat(500)}\n`.repeat(2000), [`${"a".repeat(200)}/.env`]: `K=${KEY}` });
  assert.ok(Date.now() - start < 5000, `${Date.now() - start} ms`);
});

test("env files: thousands of passwords and connection strings are read in bounded time", () => {
  const passwords = Array.from({ length: 20_000 }, (_, i) => `A${i}_PASSWORD=q7Zt2LmX${i}`);
  const urls = Array.from({ length: 5000 }, (_, i) => `U${i}=postgres://notes:q7Zt2LmX${i}@db.example/x`);
  const started = Date.now();
  const r = env([...passwords, ...urls, "LAST=postgres://notes:h4Rk8WvYs@db.example/x"].join("\n"), ".env");
  assert.ok(Date.now() - started < 8000, `${Date.now() - started} ms`);
  // The same password again inside a connection string is one thing to fix.
  assert.equal(r.findings.length, 20_001);
});
