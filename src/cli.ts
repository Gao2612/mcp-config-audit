#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { audit } from "./audit.js";
import { CHECKS, RULES } from "./checks.js";
import { formatJson, formatSarif, formatText } from "./report.js";
import { formatSelfTest, runSelfTest } from "./selfTest.js";
import { SEVERITIES, SEVERITY_RANK, type Severity } from "./types.js";
import { VERSION } from "./version.js";

const HELP = `mcp-config-audit v${VERSION}
Audits MCP server manifests and configuration. Reads files only: it never starts a server or connects to one.

Usage:
  mcp-config-audit <file-or-folder> [options]
  mcp-config-audit --self-test

Options:
  --format <text|json|sarif>     Output format (default: text)
  --output <file>                Write the report to a file
  --exclude <path>               Leave out a path, folder name or * pattern (repeatable)
  --min-severity <severity>      Only report findings at or above low, medium, high or critical
  --fail-on <severity>           Exit with 1 if a finding is at or above the severity, or if there is no grade
  --list-checks                  Print every check
  --self-test                    Audit the bundled samples and compare with the expected findings
  -h, --help                     Show this help
  -v, --version                  Show the version

Exit codes: 0 done, 1 --fail-on or --self-test failed, 2 wrong usage.`;

class UsageError extends Error {}

function isSeverity(value: string | undefined): value is Severity {
  return SEVERITIES.includes(value as Severity);
}

function main(argv: string[]): number {
  if (argv.length === 0 || argv.includes("-h") || argv.includes("--help")) {
    console.log(HELP);
    return argv.length === 0 ? 2 : 0;
  }
  if (argv.includes("-v") || argv.includes("--version")) {
    console.log(VERSION);
    return 0;
  }
  if (argv.includes("--list-checks")) {
    for (const r of RULES) {
      console.log(`${r.id} ${r.title}`);
      for (const [id, c] of Object.entries(CHECKS)) if (c.rule === r.id) console.log(`  ${id.padEnd(26)} ${c.title} (${c.cwe})`);
    }
    return 0;
  }

  let target: string | undefined;
  let format = "text";
  let output: string | undefined;
  let minSeverity: Severity | undefined;
  let failOn: Severity | undefined;
  let selfTest = false;
  const exclude: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const value = (): string => {
      const v = argv[++i];
      if (v === undefined) throw new UsageError(`${arg} needs a value`);
      return v;
    };
    const severity = (): Severity => {
      const v = value();
      if (!isSeverity(v)) throw new UsageError(`${arg} takes low, medium, high or critical, not "${v}"`);
      return v;
    };
    if (arg === "--format") {
      format = value();
      if (!/^(?:text|json|sarif)$/.test(format)) throw new UsageError(`--format takes text, json or sarif, not "${format}"`);
    } else if (arg === "--output") output = value();
    else if (arg === "--exclude") exclude.push(value());
    else if (arg === "--min-severity") minSeverity = severity();
    else if (arg === "--fail-on") failOn = severity();
    else if (arg === "--self-test") selfTest = true;
    else if (arg.startsWith("-")) throw new UsageError(`Unknown option: ${arg}`);
    else if (target !== undefined) throw new UsageError(`Only one target is allowed, and "${arg}" is a second one`);
    else target = arg;
  }

  if (selfTest) {
    const result = runSelfTest(path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "samples"));
    write(format === "json" ? JSON.stringify(result, null, 2) : formatSelfTest(result), output);
    return result.passed === result.total && result.total > 0 ? 0 : 1;
  }
  if (target === undefined) throw new UsageError("Name a file or folder to audit");
  if (!fs.existsSync(target)) throw new UsageError(`No such file or folder: ${target}`);

  const result = audit({ target, exclude });
  const failed = failOn !== undefined && (result.summary.score === null || result.findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[failOn as Severity]));
  // --min-severity trims the report. It must not decide whether --fail-on fails.
  const shown = minSeverity ? audit({ target, exclude, minSeverity }) : result;
  write(format === "json" ? formatJson(shown) : format === "sarif" ? formatSarif(shown) : formatText(shown), output);
  return failed ? 1 : 0;
}

function write(text: string, output: string | undefined): void {
  if (output === undefined) {
    // Not writeSync: a slow reader at the other end of a pipe would cut a long report short.
    process.stdout.write(`${text}\n`);
    return;
  }
  const file = path.resolve(output);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, `${text}\n`);
  console.error(`Report written to ${file}`);
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (e) {
  console.error(e instanceof UsageError ? `${e.message}\nRun mcp-config-audit --help for usage.` : `mcp-config-audit failed: ${e instanceof Error ? e.message : String(e)}`);
  process.exitCode = 2;
}
