import assert from "node:assert/strict";
import test from "node:test";
import { parseJson, parseYaml, props, str, get } from "../src/tree.js";
import { auditFiles, checks, inTime } from "./helpers.js";

const MB = 1024 * 1024;
const image = "services:\n  notes-mcp:\n    image: acme/notes-mcp:1.0.0\n";
const open = "    ports: ['8000:8000']\n    environment: [MCP_TRANSPORT=http]\n";

test("yaml: no shape makes a file slow to read or takes all the memory", () => {
  // Each of these took minutes at half the largest size, or ended the whole program.
  const shapes = ["[", "{", "- ", "? ", "{a: ", "]", "[]", "[[]", "{]", "&a ", "!t ", "*a ", '"', "{{ a }}: {{ b }}\n", `---\n? ${"{".repeat(28)}a${"}".repeat(28)}\n: 1\n`];
  for (const unit of shapes) inTime(15_000, () => parseYaml("a.yaml", unit.repeat((0.9 * MB) / unit.length)));
  inTime(15_000, () => parseYaml("a.yaml", `- &a {b: 1}\n${"- *a\n".repeat(100_000)}`));
});

test("yaml: what is nested too deeply to read is said to be so, and not passed over", () => {
  const ok = { "mcp.json": { mcpServers: { ok: { command: "node" } } } };
  const reasons = (name: string, text: string) => auditFiles({ ...ok, [name]: text }).unread.map((u) => `${u.file}: ${u.reason}`);
  for (const unit of ["[", "{", "- ", "? ", "{a: "]) {
    for (const n of [250, 5000, 400_000]) {
      const text = `${image}    x-note:\n      ${unit.repeat(n)}`;
      assert.deepEqual(reasons("compose.yml", text), ["compose.yml: nested too deeply to read"], `${unit} ${n}`);
      assert.deepEqual(reasons("a.yaml", `mcpServers:\n  ${unit.repeat(n)}`), ["a.yaml: nested too deeply to read"], `${unit} ${n}`);
      // About something else.
      assert.deepEqual(reasons("b.yaml", `extensions:\n  ${unit.repeat(n)}`), [], `${unit} ${n}`);
    }
  }
  for (const n of [250, 5000]) assert.deepEqual(reasons("a.json", `{"mcpServers": ${"[".repeat(n)}${"]".repeat(n)}}`), ["a.json: nested too deeply to read"]);
  assert.deepEqual(reasons("a.json", `{"rows": ${"[".repeat(5000)}${"]".repeat(5000)}}`), []);
  assert.deepEqual(reasons("config.toml", `[mcp_servers.a]\ncommand = "node"\nargs = ${"[".repeat(5000)}${"]".repeat(5000)}`), ["config.toml: not valid TOML: nested too deeply"]);
  // Deeper than anyone writes is still read.
  const deep = `${image}${open}    x-note: ${"[".repeat(150)}${"]".repeat(150)}\n`;
  assert.deepEqual(auditFiles({ "compose.yml": deep }).unread, []);
  assert.deepEqual(checks(auditFiles({ "compose.yml": deep })), checks(auditFiles({ "compose.yml": image + open })));
});

test("yaml: brackets that are only text are no nesting", () => {
  const text = `${image}${open}    x-log: |\n${"      \\e[31m [ { \n".repeat(2000)}    x-say: "${"[{".repeat(3000)}"\n    # ${"[".repeat(5000)}\n`;
  const r = auditFiles({ "compose.yml": text });
  assert.deepEqual(r.unread, []);
  assert.deepEqual(checks(r), checks(auditFiles({ "compose.yml": image + open })));
});

test("yaml: aliases, merged keys, unusual keys and mistakes are read as before", () => {
  const read = (text: string) => parseYaml("a.yaml", text);
  const plain = (text: string) => props(read(text).roots[0]).map((p) => [p.key, str(p.value)]);
  // An alias stands for the last anchor of that name before it.
  assert.deepEqual(plain("a: &x 1\nb: *x\nc: &x 2\nd: *x\n"), [["a", "1"], ["b", "1"], ["c", "2"], ["d", "2"]]);
  assert.deepEqual(plain("a: *none\nb: 1\n"), [["a", undefined], ["b", "1"]]);
  assert.equal(str(get(get(read("x: &x {a: 1}\ny: {<<: *x, b: 2}\n").roots[0], "y"), "a")), "1");
  assert.deepEqual(plain("{{ .Values.name }}: 1\n1: 2\ntrue: 3\n"), [["{{ .Values.name }}", "1"], ["1", "2"], ["true", "3"]]);
  assert.match(read(`? ${"{a: ".repeat(40)}1${"}".repeat(40)}\n: 1\n`).roots[0].kind === "object" ? props(read(`? ${"{a: ".repeat(40)}1${"}".repeat(40)}\n: 1\n`).roots[0])[0].key : "", /^\{a: \{a: /);
  // A mistake leaves the rest to be read, and is named with its place.
  const broken = read("a: 1\nb: [\nc: 2\n");
  assert.match(broken.error ?? "", /^not valid YAML: .* at line \d+, column \d+$/);
  assert.equal(str(get(broken.roots[0], "a")), "1");
  assert.equal(read("a: 1\n---\nb: 2\n").roots.length, 2);
  assert.deepEqual([read("").roots, read("# note\n").roots, read("").error], [[], [], undefined]);
  assert.equal(parseJson("a.json", "{}").error, undefined);
});
