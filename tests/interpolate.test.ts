import assert from "node:assert/strict";
import test from "node:test";
import { formatJson, formatSarif, formatText } from "../src/report.js";
import { auditFiles, checks, inTime } from "./helpers.js";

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

test("compose: a credential that a server takes from .env is in that .env", () => {
  // Put together here, so that no scanner takes it for a real one.
  const key = `ghp_${"a1B2c3D4e5".repeat(4).slice(0, 36)}`;
  const found = (files: Record<string, string | object>) => {
    const r = auditFiles(files);
    assert.ok(!JSON.stringify(r).includes(key));
    return r.findings.filter((f) => f.check.startsWith("secret-")).map((f) => `${f.check}:${f.severity} ${f.file}:${f.line}`);
  };
  const env = `A=1\nGH=${key}\n`;
  const here = ["secret-literal:high .env:2"];
  const uses: object[] = [
    { environment: { GITHUB_TOKEN: "${GH}" } },
    { environment: ["GITHUB_TOKEN=${GH:?set it}"] },
    { environment: ["GH"] },
    { environment: { GH: null } },
    { environment: { AUTH: "Bearer $GH" } },
    { command: "serve --token ${GH:-}" },
    { command: ["serve", "--token=${GH}"] },
    { environment: { GITHUB_TOKEN: "${NONE:-${GH}}" } }
  ];
  for (const service of uses) assert.deepEqual(found({ "compose.yml": compose(service), ".env": env }), here, JSON.stringify(service));
  assert.deepEqual(found({ "compose.yml": compose({ environment: { GITHUB_TOKEN: "${B}" } }), ".env": `B=\${GH}\nGH=${key}\n` }), here);
  assert.deepEqual(found({ "compose.yml": compose({ env_file: ".env", environment: { GH: "${GH}" } }), ".env": env }), here);
  assert.deepEqual(found({ "compose.yml": { include: ["parts/notes.yml"] }, "parts/notes.yml": compose(uses[0]), ".env": env }), here);

  // Not used by the server, not the file that Compose reads, or left out by Git.
  assert.deepEqual(found({ "compose.yml": compose({ environment: { A: "${A}" } }), ".env": env }), []);
  assert.deepEqual(found({ "compose.yml": compose({}, { web: { image: "nginx:1", environment: { GITHUB_TOKEN: "${GH}" } } }), ".env": env }), []);
  assert.deepEqual(found({ "deploy/compose.yml": compose(uses[0]), ".env": env }), []);
  assert.deepEqual(found({ "compose.yml": compose(uses[0]), ".env": env, ".git/HEAD": "ref: refs/heads/main\n", ".gitignore": ".env\n" }), []);
  for (const value of ["", "your-token-here", "${GH_TOKEN}", "<token>"]) assert.deepEqual(found({ "compose.yml": compose(uses[0]), ".env": `GH=${value}\n` }), [], value);
});

test("compose: variables that lead to thousands of others are followed once each", () => {
  // Three lines of 14 names each lead from R to 2,744 others.
  const row = (name: string) => Array.from({ length: 14 }, (_, i) => `\${${name}${i}_}`).join("");
  const every = Array.from({ length: 14 }, (_, i) => i);
  const tree = (leaf: (n: number) => string) =>
    [`R=${row("a")}`, ...every.map((i) => `a${i}_=${row(`b${i}_`)}`), ...every.flatMap((i) => every.map((j) => `b${i}_${j}_=${row(`c${i}_${j}_`)}`)), ...every.flatMap((i) => every.flatMap((j) => every.map((k) => `c${i}_${j}_${k}_=${leaf(i * 196 + j * 14 + k)}`)))].join("\n");
  const services = (n: number, service: (i: number) => object) => ({ services: Object.fromEntries(Array.from({ length: n }, (_, i) => [`mcp-${i}`, { image: "acme/notes-mcp:1", ...service(i) }])) });
  const lines = services(1, () => ({ environment: Object.fromEntries(Array.from({ length: 60_000 }, (_, i) => [`A${i}`, "${R}"])) }));
  const many = services(4000, () => ({ environment: ["X=${R}"] }));
  const again = `services:\n  notes-mcp:\n    image: acme/notes-mcp:1\n    environment:\n${Array.from({ length: 40_000 }, (_, i) => `      A: "\${c0_0_${i % 14}_}${i}"\n`).join("")}`;
  // It took minutes, or all the memory there is, when each value kept the names it leads to.
  inTime(15_000, () => {
    for (const compose of [lines, many, again]) assert.equal(auditFiles({ "compose.yml": compose, ".env": tree(() => "") }).findings.length, 0);
    const key = (n: number) => `ghp_${String(n).padStart(4, "0")}${"a1B2c3D4e5".repeat(4).slice(0, 32)}`;
    assert.equal(auditFiles({ "compose.yml": many, ".env": tree(key) }).findings.length, 14 ** 3);
  });
});

test("compose: a variable that several servers use counts for the one that others can reach", () => {
  const at = (first: object, second: object) => auditFiles({ "compose.yml": { services: { "a-mcp": { image: "a/mcp:1", environment: ["DB_PASSWORD=${PW}"], ...first }, "b-mcp": { image: "b/mcp:1", environment: ["DB_PASSWORD=${PW}"], ...second } } }, ".env": "PW_DB=${PW}\nPW_PASSWORD=changeme\nPW=${PW_PASSWORD}\n" }).findings.filter((f) => f.file === ".env").map((f) => `${f.check}:${f.severity} ${f.server}:${f.line}`);
  const open = { ports: ["8000:8000"] };
  assert.deepEqual(at({}, {}), ["secret-common:low a-mcp:2"]);
  assert.deepEqual(at({}, open), ["secret-common:medium b-mcp:2"]);
  assert.deepEqual(at(open, {}), ["secret-common:medium a-mcp:2"]);
});

test("a credential anywhere in a service, a container or a Dockerfile is reported", () => {
  // Put together here, so that no scanner takes it for a real one.
  const key = `ghp_${"a1B2c3D4e5".repeat(4).slice(0, 36)}`;
  const random = "q7Zt2LmX9vKc4RbN8sWdP3";
  const found = (files: Record<string, string | object>) => {
    const r = auditFiles(files);
    assert.ok(!JSON.stringify(r).includes(key) && !JSON.stringify(r).includes(random));
    return r.findings.filter((f) => f.check.startsWith("secret-")).map((f) => `${f.check}:${f.severity} ${f.file}:${f.line}`);
  };
  const service = (part: string, env?: string) => found({ "compose.yml": `services:\n  notes-mcp:\n    image: acme/notes-mcp:1\n    ${part}\n`, ...(env === undefined ? {} : { ".env": env }) });
  const here = ["secret-literal:high compose.yml:4"];
  const parts = [
    `build: { context: ., args: { GITHUB_TOKEN: ${key} } }`,
    `build: { context: ., args: ["GITHUB_TOKEN=${key}"] }`,
    `labels: ["acme.api_key=${random}"]`,
    `deploy: { labels: { acme.note: ${key} } }`,
    `logging: { driver: splunk, options: { splunk-token: ${random} } }`,
    `healthcheck: { test: [CMD, curl, -H, "Authorization: Bearer ${key}", "http://localhost:8000"] }`,
    `healthcheck: { test: "curl -H 'Authorization: Bearer ${key}' http://localhost:8000" }`
  ];
  for (const part of parts) assert.deepEqual(service(part), here, part);
  // From the .env beside it, also by name alone.
  for (const part of ['build: { args: { GITHUB_TOKEN: "${GH}" } }', "build: { args: [GH] }", "build: { args: { GH: } }", 'labels: { acme.token: "${GH}" }', 'healthcheck: { test: "curl -H \'X-Key: ${GH}\' http://localhost" }']) {
    assert.deepEqual(service(part, `GH=${key}\n`), ["secret-literal:high .env:1"], part);
    assert.deepEqual(service(part, "GH=your-token\n"), [], part);
  }
  // Names, versions and defaults of a build, words that only look like names of secrets, and another service.
  for (const part of ['build: { args: { NODE_VERSION: "22.1.0", GIT_SHA: 9fceb02d0ae598e95dc970b74767f19372d61af8, DB_PASSWORD: changeme, API_KEY: "<key>" } }', "secrets: [api_key, { source: notes_token, target: token }]", 'labels: ["traefik.http.routers.notes.rule=Host(`notes.example.com`)", "acme.token=${TOKEN:-}"]', 'healthcheck: { test: "curl -f http://localhost:8000/health || exit 1" }']) assert.deepEqual(service(part), [], part);
  assert.deepEqual(found({ "compose.yml": compose({}, { web: { image: "nginx:1", build: { args: { GITHUB_TOKEN: key } } } }) }), []);

  const docker = (lines: string) => found({ Dockerfile: `FROM node:22 AS build\n${lines}\nFROM node:22\nCMD ["npx", "notes-mcp"]\n` });
  for (const line of [`ARG GITHUB_TOKEN=${key}`, `ENV API_KEY=${random}`, `LABEL acme.token=${key}`, `LABEL acme.token ${key}`, `RUN git clone https://x:${key}@git.example.com/a/b`, `RUN echo "//npm.example.com/:_authToken=${key}" > .npmrc`]) assert.deepEqual(docker(line), ["secret-literal:high Dockerfile:2"], line);
  assert.deepEqual(docker(`RUN npm ci \\\n  && curl -H "Authorization: Bearer ${key}" https://api.example.com`), ["secret-literal:high Dockerfile:3"]);
  for (const line of ["ARG GITHUB_TOKEN", "ARG API_KEY=", "ARG DB_PASSWORD=changeme", "ARG NODE_VERSION=22", "RUN git clone https://x:${GITHUB_TOKEN}@git.example.com/a/b", "RUN curl -fsSL https://dl.example.com/f/Zq8Lm2Xv7Rt4Nw9Kb3Yc5Hd6/a.tgz | tar xz", `# ARG GITHUB_TOKEN=${key}`, "LABEL org.opencontainers.image.revision=9fceb02d0ae598e95dc970b74767f19372d61af8"]) assert.deepEqual(docker(line), [], line);

  const pod = (probe: object) => found({ "pod.yaml": `apiVersion: v1\nkind: Pod\nmetadata: { name: notes }\nspec: { containers: [${JSON.stringify({ name: "mcp", image: "a/notes-mcp:1.0.0", ...probe })}] }\n` });
  const header = (value: string) => ({ livenessProbe: { httpGet: { path: "/health", port: 8000, httpHeaders: [{ name: "Authorization", value }] } } });
  assert.deepEqual(pod(header(`Bearer ${key}`)), ["secret-literal:high pod.yaml:4"]);
  assert.deepEqual(pod(header("Bearer <token>")), []);
});

test("an env file that a server is started with is not left out in silence when it is too large", () => {
  const big = `${"# filler\n".repeat(300_000)}A=1\n`;
  const unread = (files: Record<string, string | object>) => auditFiles(files).unread.map((u) => [u.file, u.reason]);
  const said = [[".env", "could not be opened, or is larger than 2 MB"]];
  assert.deepEqual(unread({ "compose.yml": compose({ env_file: ".env" }), ".env": big }), said);
  assert.deepEqual(unread({ "compose.yml": compose({ environment: { A: "${A}" } }), ".env": big }), said);
  assert.deepEqual(unread({ "mcp.json": { mcpServers: { notes: { command: "node", envFile: ".env" } } }, ".env": big }), said);
  assert.equal(auditFiles({ "compose.yml": compose({ env_file: ".env" }), ".env": big }).summary.score, null);
  // One that is not here is another matter, and so is one that no MCP server has to do with.
  assert.deepEqual(unread({ "compose.yml": compose({ env_file: ".env" }) }), []);
  const ok = { "mcp.json": { mcpServers: { ok: { command: "node" } } } };
  assert.deepEqual(unread({ ...ok, "web/compose.yml": { services: { web: { image: "nginx:1", env_file: ".env", environment: { A: "${A}" } } } }, "web/.env": big }), []);
});

test("compose: hostile variables are read in one pass", () => {
  inTime(20_000, () => {
    const big = 1_500_000;
    for (const unit of ["${", "${A:-", "$", "$$", "${A", "${A}", "$A", "}", "${A:-${B}", "${A:?", "{", "${A:-x}"]) {
      const text = unit.repeat(big / unit.length);
      auditFiles({ "compose.yml": compose({ ports: ["1:1"], environment: { X: text } }), ".env": "A=/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nB=1\n" });
    }
    // Variables that lead back to themselves or multiply.
    assert.deepEqual(at({ ports: ["${A}:1:1"] }, "A=${B}\nB=${A}\n"), at({ ports: ["${A}:1:1"] }));
    auditFiles({ "compose.yml": compose({ command: "x ${V60}" }), ".env": `V0=/a\n${Array.from({ length: 60 }, (_, i) => `V${i + 1}=\${V${i}}\${V${i}}`).join("\n")}\n` });
    auditFiles({ "compose.yml": compose({ environment: Object.fromEntries(Array.from({ length: 20_000 }, (_, i) => [`K${i}`, `\${V${i}}`])) }), ".env": Array.from({ length: 50_000 }, (_, i) => `V${i}=/${i}`).join("\n") });
  });
});

test("compose: a database that anyone can reach is named", () => {
  const near = { ports: ["127.0.0.1:8000:8000"], environment: { MCP_AUTH_TOKEN: "${T}" } };
  const with_ = (store: object, name = "store") => checks(run(near, undefined, { [name]: store })).filter((x) => x.startsWith("store-") || x.startsWith("publish"));
  const FOUND = ["store-open:medium"];
  for (const store of [
    { image: "redis:7-alpine", ports: ["6379:6379"] },
    { image: "redis", ports: ["${REDIS_PORT:-6379}:6379"], command: "redis-server --save 60 1 --loglevel warning" },
    { image: "docker.io/valkey/valkey:8", ports: ["0.0.0.0:6379:6379"] },
    { image: "mongo:7", ports: ["27017:27017"] },
    { image: "memcached:1", ports: ["11211:11211"] },
    { image: "postgres:16", ports: ["5432:5432"], environment: { POSTGRES_HOST_AUTH_METHOD: "trust" } },
    { image: "qdrant/qdrant", ports: ["6333:6333"] },
    { image: "docker.elastic.co/elasticsearch/elasticsearch:8.1.0", ports: ["9200:9200"], environment: ["xpack.security.enabled=false"] },
    { image: "neo4j:5", ports: ["7687:7687"], environment: ["NEO4J_AUTH=none"] },
    { image: "redis:7", network_mode: "host" }
  ]) assert.deepEqual(with_(store), FOUND, JSON.stringify(store));
  for (const store of [
    { image: "redis:7" },
    { image: "redis:7", expose: ["6379"] },
    { image: "redis:7", ports: ["127.0.0.1:6379:6379"] },
    { image: "redis:7", ports: ["6379:6379"], command: ["redis-server", "--requirepass", "${REDIS_PASSWORD}"] },
    { image: "redis:7", ports: ["6379:6379"], command: "sh -c 'redis-server --requirepass $$REDIS_PASSWORD'" },
    // What is in the file is not known.
    { image: "redis:7", ports: ["6379:6379"], command: "redis-server /usr/local/etc/redis/redis.conf" },
    { image: "redis:7", ports: ["6379:6379"], env_file: "redis.env" },
    { image: "bitnami/redis:7", ports: ["6379:6379"], environment: ["REDIS_PASSWORD=${P}"] },
    { image: "mongo:7", ports: ["27017:27017"], environment: { MONGO_INITDB_ROOT_USERNAME: "root", MONGO_INITDB_ROOT_PASSWORD: "${P}" } },
    { image: "postgres:16", ports: ["5432:5432"], environment: { POSTGRES_PASSWORD: "${P}" } },
    { image: "qdrant/qdrant", ports: ["6333:6333"], environment: { QDRANT__SERVICE__API_KEY: "${K}" } },
    { image: "docker.elastic.co/elasticsearch/elasticsearch:8.1.0", ports: ["9200:9200"] },
    { image: "neo4j:5", ports: ["7687:7687"], environment: ["NEO4J_AUTH=neo4j/${P}"] },
    { image: "acme/redis-exporter:1", ports: ["9121:9121"] },
    { image: "nginx:1", ports: ["80:80"] }
  ]) assert.deepEqual(with_(store), [], JSON.stringify(store));
  // Without an MCP server in the file it is not about MCP.
  assert.equal(auditFiles({ "compose.yml": { services: { web: { image: "acme/web" }, redis: { image: "redis:7", ports: ["6379:6379"] } } } }).summary.files, 0);
  const r = run(near, "P=0.0.0.0\n", { cache: { image: "redis:7", ports: ["${P:-127.0.0.1}:6379:6379"] } });
  assert.deepEqual(r.findings.filter((f) => f.check === "store-open").map((f) => [f.server, f.evidence]), [["notes-mcp", "cache (redis) on port 0.0.0.0:6379:6379 (P set in .env)"]]);
});

test("compose: an include can name the env files and the folder that its variables come from", () => {
  const service = "services:\n  notes-mcp:\n    image: acme/notes-mcp:1.0.0\n    ports: ['${BIND:-127.0.0.1}:8000:8000']\n";
  const at = (include: string, files: Record<string, string>) => auditFiles({ "compose.yml": `include:\n  - path: sub/compose.yml\n${include}`, "sub/compose.yml": service, ...files });
  const open = ["no-auth-exposed:high", "publish-all:medium"];
  const near = ["no-auth-network:low"];
  const ALL = "BIND=0.0.0.0\n";
  const HERE = "BIND=127.0.0.1\n";
  for (const [include, files, expected] of [
    ["    env_file: sub/x.env\n", { "sub/x.env": ALL }, open],
    // It stands in for the .env beside the file, whatever that says.
    ["    env_file: sub/x.env\n", { "sub/x.env": ALL, "sub/.env": HERE }, open],
    ["    env_file: sub/x.env\n", { "sub/x.env": HERE, "sub/.env": ALL }, near],
    ["    env_file: [sub/x.env, sub/y.env]\n", { "sub/x.env": HERE, "sub/y.env": ALL }, open],
    ["    env_file: [sub/x.env, sub/y.env]\n", { "sub/x.env": ALL, "sub/y.env": HERE }, near],
    // The project that includes has the last word.
    ["    env_file: sub/x.env\n", { "sub/x.env": ALL, ".env": HERE }, near],
    ["    env_file: sub/x.env\n", { "sub/x.env": HERE, ".env": ALL }, open],
    ["    project_directory: other\n", { "other/.env": ALL, "sub/.env": HERE }, open],
    ["    project_directory: other\n", { "other/.env": HERE, "sub/.env": ALL }, near],
    ["    env_file: []\n", { "sub/.env": ALL }, near]
  ] as [string, Record<string, string>, string[]][]) {
    const r = at(include, files);
    assert.deepEqual([checks(r).filter((c) => !c.startsWith("bind-all")), r.unread], [expected, []], include + JSON.stringify(files));
  }
});

test("compose: an env file of an include that is not here, or too large, is no guess", () => {
  const service = "services:\n  notes-mcp:\n    image: acme/notes-mcp:1.0.0\n    ports: ['${BIND:-127.0.0.1}:8000:8000']\n";
  const at = (name: string, files: Record<string, string>) => auditFiles({ "compose.yml": `include:\n  - path: sub/compose.yml\n    env_file: "${name}"\n`, "sub/compose.yml": service, ...files });
  for (const name of ["sub/gone.env", "../../out.env", "${WHERE}/x.env"]) {
    const r = at(name, { "sub/.env": "BIND=0.0.0.0\n" });
    assert.deepEqual([checks(r), r.unread], [["no-auth-network:low"], []], name);
  }
  const large = at("sub/x.env", { "sub/x.env": `BIND=0.0.0.0\n${"#".repeat(6_000_000)}\n` });
  assert.deepEqual([large.unread.map((u) => u.file), large.summary.score], [["sub/x.env"], null]);
});
