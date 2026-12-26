import fs from "node:fs";
import path from "node:path";
import { audit } from "./audit.js";
import type { Severity } from "./types.js";

export interface SampleCase {
  /** Folder or file under samples/. */
  path: string;
  about: string;
  /** Exactly what must be reported: `check:severity`. */
  expect: string[];
}

export interface CaseResult {
  path: string;
  about: string;
  kind: "should-flag" | "should-pass";
  ok: boolean;
  missing: string[];
  unexpected: string[];
}

export interface SelfTestResult {
  score: number;
  passed: number;
  total: number;
  cases: CaseResult[];
}

export function loadCases(samplesDir: string): SampleCase[] {
  return JSON.parse(fs.readFileSync(path.join(samplesDir, "cases.json"), "utf8")) as SampleCase[];
}

/** Audits every sample and compares the findings, one by one, with what each sample is meant to give. */
export function runSelfTest(samplesDir: string): SelfTestResult {
  const cases = loadCases(samplesDir).map((c): CaseResult => {
    const found = audit({ target: path.join(samplesDir, c.path) }).findings.map((f) => `${f.check}:${f.severity satisfies Severity}`);
    const missing = subtract(c.expect, found);
    const unexpected = subtract(found, c.expect);
    return {
      path: c.path,
      about: c.about,
      kind: c.path.startsWith("should-pass") ? "should-pass" : "should-flag",
      ok: missing.length === 0 && unexpected.length === 0,
      missing,
      unexpected
    };
  });
  const passed = cases.filter((c) => c.ok).length;
  return { score: cases.length === 0 ? 0 : Math.floor((passed / cases.length) * 100), passed, total: cases.length, cases };
}

/** What is in `a` and not in `b`, counting repeats. */
function subtract(a: string[], b: string[]): string[] {
  const left = [...b];
  return a.filter((x) => {
    const i = left.indexOf(x);
    if (i >= 0) left.splice(i, 1);
    return i < 0;
  });
}

export function formatSelfTest(r: SelfTestResult): string {
  const lines = r.cases.map((c) => {
    const detail = [c.missing.length > 0 ? `missing ${c.missing.join(", ")}` : "", c.unexpected.length > 0 ? `unexpected ${c.unexpected.join(", ")}` : ""].filter(Boolean).join("; ");
    return `${c.ok ? "ok  " : "FAIL"} ${c.path} - ${c.about}${detail ? ` (${detail})` : ""}`;
  });
  const by = (kind: CaseResult["kind"]): string => `${r.cases.filter((c) => c.kind === kind && c.ok).length}/${r.cases.filter((c) => c.kind === kind).length}`;
  return [...lines, "", `Self-test: ${r.score}/100 (should flag ${by("should-flag")}, should pass ${by("should-pass")})`].join("\n");
}
