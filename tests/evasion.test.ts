import assert from "node:assert/strict";
import test from "node:test";
import { auditFiles, checks, mcp } from "./helpers.js";

type Case = [expected: string, files: Record<string, string | object>];

const args = (...a: string[]): Record<string, object> => mcp({ command: "acme-mcp", args: a });
const env = (e: object): Record<string, object> => mcp({ command: "acme-mcp", env: e });
const sh = (line: string): Record<string, object> => mcp({ command: "sh", args: ["-c", line] });
const docker = (...a: string[]): Record<string, object> => mcp({ command: "docker", args: a });
const compose = (body: string): Record<string, string> => ({ "compose.yml": `services:\n  mcp:\n    image: acme/mcp\n${body}` });

function flags(cases: Case[]): void {
  for (const [expected, files] of cases) {
    const found = checks(auditFiles(files));
    assert.ok(found.some((f) => f.startsWith(`${expected}:`)), `${expected} not found in ${JSON.stringify(files)}: ${found.join(" ")}`);
  }
}

/** Nothing above a hint. */
function passes(cases: Record<string, string | object>[]): void {
  for (const files of cases) assert.deepEqual(checks(auditFiles(files)).filter((c) => !c.endsWith(":low")), [], JSON.stringify(files));
}

test("CA-001: ways to switch authentication off", () => {
  flags([
    ...["--no-auth", "--disable-auth", "--insecure-no-auth", "--auth=false", "--allow-unauthenticated"].map((a): Case => ["auth-disabled", args(a)]),
    ...[{ ACME_AUTH_DISABLED: "true" }, { API_KEY_REQUIRED: "false" }, { REQUIRE_TOKEN: "false" }, { MCP_REQUIRE_API_KEY: "0" }, { SKIP_AUTH: "yes" }, { AUTH_MODE: "none" }].map((e): Case => ["auth-disabled", env(e)])
  ]);
  passes([env({ KAFKA_AUTH_ENABLED: "false" }), env({ REQUIRE_TOKEN: "true" }), env({ GITHUB_AUTH_DISABLED: "true" }), args("--no-author")]);
});

test("CA-002: ways to write every interface", () => {
  flags([
    ...["0", "0x0", "000.000.000.000", "::ffff:0.0.0.0", "0:0:0:0:0:0:0:0", '"0.0.0.0"'].map((v): Case => ["bind-all", args("--host", v)]),
    ["bind-all", args('--host="0.0.0.0"')],
    ["bind-all", args("-b", "0.0.0.0:9000")],
    ["bind-all", args("--url", "http://0.0.0.0:9000/mcp")],
    ["bind-all", args("0.0.0.0:8080")],
    ["bind-all", env({ ACME_HOST: "0.0.0.0" })],
    ["bind-all", env({ UVICORN_ARGS: "--host 0.0.0.0 --port 1" })],
    ["bind-all", sh("cd /srv&&acme-mcp --host 0.0.0.0")],
    ["bind-all", mcp({ command: "powershell", args: ["-Command", "acme-mcp --host 0.0.0.0"] })],
    ["bind-all", mcp({ command: "pwsh", args: ["-enc", Buffer.from("acme-mcp --host 0.0.0.0", "utf16le").toString("base64")] })]
  ]);
  passes([env({ REDIS_HOST: "0.0.0.0" }), args("--host", "10"), args("--retries", "0"), env({ ACME_HOST: "acme.example" }), sh("echo --host 0.0.0.0; acme-mcp")]);
});

test("CA-002 and CA-003: docker options in every form", () => {
  flags([
    ["publish-all", docker("run", "-P", "acme/mcp")],
    ["publish-all", docker("run", "-itP", "acme/mcp")],
    ["publish-all", docker("run", "-itp", "80:80", "acme/mcp")],
    ["publish-all", docker("container", "run", "-p80:80", "acme/mcp")],
    ["publish-all", sh("docker run -p 80:80 acme/mcp")],
    ["isolation-off", docker("run", "--security-opt", "seccomp=unconfined", "acme/mcp")],
    ["isolation-off", compose("    security_opt: ['seccomp:unconfined']\n")],
    ["runs-as-root", sh("cd /srv; sudo -E acme-mcp")],
    ["bind-all", mcp({ command: "sudo", args: ["-u", "root", "acme-mcp", "--host", "0.0.0.0"] })]
  ]);
  passes([docker("run", "-it", "--rm", "acme/mcp"), docker("run", "-ip", "127.0.0.1:80:80", "acme/mcp"), compose("    security_opt: ['no-new-privileges:true']\n")]);
});

test("a half-written port mapping is shown as it is", () => {
  const found = auditFiles(compose("    ports:\n      - published: 80\n")).findings.find((f) => f.check === "publish-all");
  assert.equal(found?.evidence, "80");
});
