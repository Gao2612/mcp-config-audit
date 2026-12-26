import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { CHECKS } from "../src/checks.js";
import { loadCases, runSelfTest } from "../src/selfTest.js";
import { project } from "./helpers.js";

const samples = path.resolve("samples");

test("every sample gives exactly the findings it is meant to give", () => {
  const r = runSelfTest(samples);
  assert.deepEqual(r.cases.filter((c) => !c.ok), []);
  assert.equal(r.score, 100);
});

test("every check has a sample, and every sample folder is listed", () => {
  const cases = loadCases(samples);
  const covered = new Set(cases.flatMap((c) => c.expect.map((e) => e.split(":")[0])));
  assert.deepEqual(Object.keys(CHECKS).filter((id) => !covered.has(id)), []);
  const listed = new Set(cases.map((c) => c.path.split("/").slice(0, 2).join("/")));
  for (const kind of ["should-flag", "should-pass"]) for (const d of fs.readdirSync(path.join(samples, kind))) assert.ok(listed.has(`${kind}/${d}`), `${kind}/${d} is not in cases.json`);
});

test("the self-test fails on a missing and on an extra finding", () => {
  const config = { mcpServers: { a: { command: "x", autoApprove: ["*"] } } };
  const dir = project({
    "should-flag/a/mcp.json": config,
    "should-pass/b/mcp.json": config,
    "cases.json": [
      { path: "should-flag/a", about: "", expect: ["auto-approve-all:high", "fs-root:high"] },
      { path: "should-pass/b", about: "", expect: [] }
    ]
  });
  const r = runSelfTest(dir);
  assert.equal(r.score, 0);
  assert.deepEqual(r.cases[0].missing, ["fs-root:high"]);
  assert.deepEqual(r.cases[1].unexpected, ["auto-approve-all:high"]);
});
