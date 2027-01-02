import { append } from "./append.js";
import fs from "node:fs";
import path from "node:path";
import { readChartArchive } from "./archive.js";
import { npmCredentials, privateKeys } from "./credentials.js";
import { CHECKS } from "./checks.js";
import { readBundle, unpackedFiles } from "./bundle.js";
import { decode } from "./decode.js";
import { examples, isGuide } from "./docs.js";
import { isEnvFile, isEnvTemplate, readEnv, staysLocal } from "./env.js";
import { type ComposeRef, composeRefs, expandNested, extractCompose, extractDockerfile, extractScripts, extractServers, CLIENT_SIGN_IN, isComposeFile, newServer, setAside } from "./extract.js";
import { extractKubernetes, isTemplate, KUBE_HINT, type KubeObject, kubeObjects, largeManifest } from "./kubernetes.js";
import { chartObjects, chartOf, outerCharts, type Reader } from "./helm.js";
import { Interpolation } from "./interpolate.js";
import { exposure } from "./facts.js";
import { evaluate } from "./rules.js";
import { squeeze } from "./squeeze.js";
import { shellServers } from "./shell.js";
import { parseToml } from "./toml.js";
import { get, type Origin, parseJson, parseYaml, type ParsedDoc, props, makeDoc, str } from "./tree.js";
import { SEVERITY_RANK, type AuditResult, type Finding, type Grade, type ServerDecl, type Setting, type Severity, type SkippedFile } from "./types.js";
import { VERSION } from "./version.js";

export interface AuditOptions {
  /** File or directory. */
  target: string;
  /** Relative paths, folder names or `*` patterns to leave out. */
  exclude?: string[];
  minSeverity?: Severity;
}

const MAX_BYTES = 2 * 1024 * 1024;
const TOO_LARGE = `larger than ${MAX_BYTES / 1024 / 1024} MB`;
const UNREADABLE = `could not be opened, or is ${TOO_LARGE}`;
const MAX_PEEK_BYTES = 64 * 1024 * 1024;
/** How many variables are copied into servers, for a file that starts thousands of them with one long env file. */
const MAX_FILLED = 200_000;
const MAX_BUNDLE_BYTES = 200 * 1024 * 1024;
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "out", "target", "vendor", ".venv", "venv", "__pycache__", ".next", "coverage", "site-packages", ".tox"]);
const SKIP_JSON = /^(?:package-lock|npm-shrinkwrap|tsconfig[\w.-]*|composer\.lock|renovate|\.eslintrc|\.prettierrc|turbo|lerna|angular|nx)\.json$|\.tsbuildinfo$/i;
/** A file without any of these words cannot hold what the extractors look for. */
const JSON_HINT = /mcpServers|mcp_servers|context_servers|modelcontextprotocol|manifest_version|dxt_version|inputSchema|input_schema|readOnlyHint|"mcp"|"servers"|registryType|registry_type|serverInfo|protocolVersion|chat\.tools\.|enableAllProjectMcpServers|bypassPermissions|mcp__/;
const YAML_HINT = /mcpServers|mcp_servers|context_servers|^extensions:\s*$/m;
/** Words that settle it, for files that are too large to be read in full without any padding. */
const STRONG_HINT = /mcpServers|mcp_servers|context_servers|modelcontextprotocol|"mcp_config"|enableAllProjectMcpServers|"chat\.tools\.[\w.]{0,20}autoApprove"|"mcp"\s{0,100}:\s{0,100}\{\s{0,100}"servers"/;
/** The extensions of Goose, and a list of tools. */
const isLargeGoose = (text: string): boolean => /^extensions:[ \t]*\r?$/m.test(text) && /^[ \t]+type:[ \t]*["']?(?:stdio|sse|streamable_http)\b/m.test(text);
const isLargeToolsList = (text: string): boolean => /"tools"\s{0,100}:\s{0,100}\[/.test(text) && /"inputSchema"\s{0,100}:\s{0,100}\{/.test(text);
const SMITHERY = /^smithery\.ya?ml$/i;
const MCP_NAME = /mcp|claude_desktop_config|^server\.json$|^manifest\.json$/i;
const CLIENT_DIR = /^\.(?:vscode|cursor|claude|codex|gemini|continue|windsurf|roo|kiro|amazonq|zed|cline|opencode|goose|junie|trae|qwen|mcp)$/i;

/** `"mcp\u0053ervers"` is `mcpServers` to every parser. */
function hints(re: RegExp, text: string): boolean {
  if (re.test(text)) return true;
  return /\\[uUx][\da-fA-F]{2}/.test(text) && re.test(text.replace(/\\(?:u([\da-fA-F]{4})|x([\da-fA-F]{2})|U0{0,4}([\da-fA-F]{4}))/g, (_, a?: string, b?: string, c?: string) => String.fromCharCode(parseInt(a ?? b ?? c ?? "0", 16))));
}

const WEIGHT: Record<Severity, number> = { critical: 45, high: 20, medium: 8, low: 0 };

export function audit(options: AuditOptions): AuditResult {
  const target = path.resolve(options.target);
  const stat = fs.statSync(target);
  const single = stat.isFile();
  const base = single ? path.dirname(target) : target;
  const unread: SkippedFile[] = [];
  const files = single ? [target] : walk(target, options.exclude ?? [], unread);

  const audited: AuditResult["audited"] = [];
  const servers: ServerDecl[] = [];
  const hits: Finding[] = [];
  const projects = new ProjectIndex(base);
  const envFiles = files.filter((file) => isEnvFile(path.basename(file)));
  const depth = (file: string): number => file.split(path.sep).length;
  // A Compose file says how the ones further down are read.
  const queue: Job[] = files
    .filter((file) => !isEnvFile(path.basename(file)))
    .map((file) => ({ file, rank: isComposeFile(path.basename(file)) ? depth(file) : Infinity }))
    .sort((a, b) => (a.rank === b.rank ? 0 : a.rank - b.rank))
    .map(({ file }) => ({ file }));
  // A file that is taken in is a Compose file whatever it is called.
  const queued = new Set(files.filter((file) => isComposeFile(path.basename(file))));
  /** The folder of the Compose file that took it in, whose .env counts first. */
  const started = new Map<string, string>();
  /** The env files that stand in for the .env beside a file that is taken in. */
  const given = new Map<string, string[]>();
  const refer: Refer = (from, ref, matters) => {
    const file = path.resolve(path.dirname(from), ref.file);
    const key = ref.service === undefined ? file : `${file}#${ref.service}`;
    const project = started.get(from) ?? path.dirname(from);
    if (!started.has(file)) {
      started.set(file, project);
      const here = path.dirname(from);
      // One that is not here is like a .env that is not here.
      if (ref.envFiles) given.set(file, [...ref.envFiles].reverse().map((f) => path.resolve(here, f)));
      else if (ref.folder !== undefined) given.set(file, [path.join(path.resolve(here, ref.folder), ".env")]);
    }
    if (queued.has(key) || excluded(toRelative(base, file), options.exclude ?? [])) return;
    queued.add(key);
    const problem = /[$:]/.test(ref.file) ? "was not looked up" : outside(base, file) ?? (isFile(file) ? undefined : "is not here");
    if (problem) {
      if (matters) unread.push({ file: toRelative(base, from), reason: `it takes settings from ${ref.file.slice(0, 200)}, which ${problem}` });
    } else queue.push({ file, compose: true, service: ref.service });
  };
  const manifests = new Manifests();
  const filled: Filled = new Map();
  const sources: Sources = new Map();
  const charts = new Set(files.filter((file) => path.basename(file) === "Chart.yaml").map((file) => path.dirname(file)));
  const settings = new EnvIndex(base, options.exclude ?? []);
  const take = (file: string, read: (rel: string) => ServerDecl[]): void => {
    const rel = toRelative(base, file);
    let found: ServerDecl[] = [];
    try {
      found = read(rel);
      for (const s of found) {
        expandNested(s);
        settings.fill(s, file);
      }
      sources.get(rel)?.(found);
      sources.delete(rel);
      append(hits, collect(found, filled));
      for (const reason of new Set(found.flatMap((s) => s.unreadPart ?? []))) unread.push({ file: rel, reason });
    } catch (e) {
      // One file made to break the audit must not hide what is in the others.
      unread.push({ file: rel, reason: `could not be audited: ${e instanceof Error ? e.message.split("\n")[0] : "unknown error"}` });
      return;
    }
    if (found.length === 0) return;
    append(servers, found);
    for (const file of new Set(found.map((s) => s.loc.file))) {
      const here = found.filter((s) => s.loc.file === file);
      audited.push({ file, kinds: [...new Set(here.map((s) => s.kind))], servers: [...new Set(here.map((s) => s.name))] });
    }
  };
  const on: Reading = { single, projects, unread, refer, manifests, charts, settings, filled, sources };
  for (const job of queue) take(job.file, (rel) => readFile({ ...job, project: started.get(job.file), env: given.get(job.file) }, rel, on));
  // A bundle can lie in another one.
  const looked = new Set<string>();
  const walked = new Set(envFiles);
  for (const [dir, main] of settings.bundles.all()) {
    const inner = (name: string): string => toRelative(base, path.join(dir, name));
    // Built code is left out of the walk, but here it is what everyone gets. Env files elsewhere come later.
    for (const f of unpackedFiles(dir, looked, (name) => walked.has(path.join(dir, name)) || settings.leftOut(inner(name)))) {
      const file = path.join(dir, f.name);
      const text = f.text;
      if (text === undefined) {
        const at = inner(f.name) || ".";
        if (!unread.some((u) => u.file === at)) unread.push({ file: at, reason: `could not be read: ${f.problem ?? "unknown error"}` });
      } else if (!isEnvFile(path.basename(file))) take(file, (rel) => credentialFile(rel, f.name, text, main.name));
      else if (!settings.used.has(file)) take(file, (rel) => bundleEnv(rel, readEnv(makeDoc(rel, text)), main, settings.bundles.startedWith(file) !== undefined));
    }
  }
  // Manifests of one folder are applied together.
  for (const [dir, { objects, large }] of manifests) {
    take(dir, () => {
      const found = extractKubernetes(objects);
      if (found.length > 0) for (const file of large) unread.push({ file, reason: TOO_LARGE });
      return found;
    });
  }
  const budget = { unpacked: MAX_UNPACKED };
  const rivals = new Map<string, string>();
  for (const dir of outerCharts(charts)) take(dir, () => readChart(dir, chartReader(base, options.exclude ?? [], budget), unread, rivals));
  // What a server above was started with was looked at there, with the rest of what it is started with.
  for (const file of envFiles) if (!settings.used.has(file)) take(file, (rel) => readEnvFile(file, rel, single || projects.isMcp(path.dirname(file)), settings, unread));

  for (const file of settings.missed) {
    const rel = toRelative(base, file);
    if (!unread.some((u) => u.file === rel)) unread.push({ file: rel, reason: UNREADABLE });
  }

  const guides = new Set(audited.filter((a) => a.kinds.includes("documentation")).map((a) => a.file));
  const all = foldExamples(inOrder(dropTwins(once(hits), rivals)), guides);
  const min = options.minSeverity ? SEVERITY_RANK[options.minSeverity] : 0;
  const findings = all.filter((f) => SEVERITY_RANK[f.severity] >= min);
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;

  const ungraded =
    audited.length === 0 && unread.length === 0
      ? "no MCP configuration was found"
      : unread.length > 0
        ? `${unread.length} configuration file${unread.length > 1 ? "s were" : " was"} not read in full: ${unread.slice(0, 5).map((u) => `${u.file} (${u.reason})`).join(", ")}${unread.length > 5 ? ` and ${unread.length - 5} more` : ""}`
        : audited.every((a) => guides.has(a.file) || a.kinds.includes("env-file"))
          ? `only ${[...(guides.size > 0 ? ["examples in documentation"] : []), ...(audited.length > guides.size ? ["env files"] : [])].join(" and ")} were found, no configuration`
          : undefined;
  // Scored on everything that was found, whatever the report leaves out.
  const score = ungraded ? null : Math.max(0, 100 - all.reduce((sum, f) => sum + WEIGHT[f.severity], 0));
  return {
    tool: "mcp-config-audit",
    version: VERSION,
    target: options.target,
    summary: {
      files: audited.length,
      servers: servers.filter((s) => !s.packed && !s.again).length,
      tools: servers.reduce((n, s) => n + s.tools.length, 0),
      score,
      grade: gradeOf(score),
      ...(ungraded ? { ungraded } : {}),
      bySeverity
    },
    audited,
    unread,
    findings
  };
}

function gradeOf(score: number | null): Grade {
  if (score === null) return "N/A";
  return score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
}

function collect(servers: ServerDecl[], filled: Filled): Finding[] {
  const out = new Map<string, Finding>();
  for (const s of servers) {
    for (const h of evaluate(s)) {
      if (s.packed && (h.loc.file !== s.packed.file || (s.packed.secretsOnly && !h.check.startsWith("secret-")))) continue;
      const info = CHECKS[h.check];
      const names = filled.get(h.loc.file)?.get(h.loc.path);
      if (names) h.evidence += ` (${[...names].slice(0, 5).join(" and ")} set in .env)`;
      const key = `${h.check}|${h.loc.file}|${h.loc.line}|${h.loc.column}|${h.evidence}`;
      const old = out.get(key);
      if (old && SEVERITY_RANK[old.severity] >= SEVERITY_RANK[h.severity]) continue;
      out.set(key, {
        ruleId: info.rule,
        check: h.check,
        title: info.title,
        severity: h.severity,
        confidence: h.confidence,
        cwe: info.cwe,
        ...h.loc,
        server: s.name,
        evidence: h.evidence,
        why: info.why,
        falsePositive: info.falsePositive,
        remediation: info.remediation
      });
    }
  }
  return foldHints([...out.values()]);
}

/** Two servers can be started with one env file, and what is wrong in it is one thing to fix. */
function once(findings: Finding[]): Finding[] {
  const out = new Map<string, Finding>();
  for (const f of findings) {
    const key = `${f.check}|${f.file}|${f.line}|${f.column}|${f.evidence}`;
    const old = out.get(key);
    if (!old || SEVERITY_RANK[old.severity] < SEVERITY_RANK[f.severity]) out.set(key, f);
  }
  return [...out.values()];
}

function inOrder(findings: Finding[]): Finding[] {
  return findings.sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.ruleId.localeCompare(b.ruleId) || a.file.localeCompare(b.file) || a.line - b.line || a.column - b.column
  );
}

/** A client file can list dozens of remote servers; one hint says it for all of them. */
function foldHints(findings: Finding[]): Finding[] {
  const first = new Map<string, { f: Finding; more: number }>();
  const out: Finding[] = [];
  for (const f of findings) {
    if (f.check !== "remote-auth-undeclared") {
      out.push(f);
      continue;
    }
    const seen = first.get(f.file);
    if (seen) seen.more++;
    else {
      first.set(f.file, { f, more: 0 });
      out.push(f);
    }
  }
  for (const { f, more } of first.values()) if (more > 0) f.evidence += ` and ${more} more in this file`;
  return out;
}

interface Job {
  file: string;
  /** Reached from a Compose file, whatever it is called. */
  compose?: boolean;
  /** Only the service another file extends. */
  service?: string | undefined;
  /** The folder of the Compose file that took it in, and what that one says of the variables in it. */
  project?: string | undefined;
  env?: string[] | undefined;
}
/** Variables that were filled in, by file and by the path of the value. */
type Filled = Map<string, Map<string, Set<string>>>;
/** Adds what the servers of a Compose file are filled in from, once all else is known about them. */
type Sources = Map<string, (servers: ServerDecl[]) => void>;
/** Kubernetes objects by folder, and the files there that were too large to be read. */
class Manifests extends Map<string, { objects: KubeObject[]; large: string[] }> {
  at(dir: string): { objects: KubeObject[]; large: string[] } {
    const here = this.get(dir) ?? { objects: [], large: [] };
    this.set(dir, here);
    return here;
  }
}
type Refer = (from: string, ref: ComposeRef, matters: boolean) => void;

function isFile(file: string): boolean {
  try {
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
}

/** Where a file of a chart is in the first chart of the same name, by the folders in `rivals`. */
function inFirst(file: string, rivals: Map<string, string>): string {
  let at = file;
  for (let n = 0, end = at.indexOf("/"); end >= 0 && n < 10; end = at.indexOf("/", end + 1)) {
    const first = rivals.get(at.slice(0, end));
    if (first === undefined) continue;
    at = first + at.slice(end);
    end = -1;
    n++;
  }
  return at;
}

/** The servers of a chart. Where it holds two charts of one name, those of each. */
function readChart(dir: string, read: Reader, unread: SkippedFile[], rivals: Map<string, string>): ServerDecl[] {
  const chart = chartObjects(dir, read, unread);
  for (const [other, first] of chart.rivals) rivals.set(other, first);
  const known = new Set<string>();
  return chart.ways.flatMap((objects) => {
    const servers = extractKubernetes(objects);
    const names = servers.map((s) => `${inFirst(s.loc.file, rivals)}|${s.name}`);
    servers.forEach((s, i) => (s.again = known.has(names[i])));
    for (const name of names) known.add(name);
    return servers;
  });
}

/** What two charts of one name both say is one thing to fix. */
function dropTwins(findings: Finding[], rivals: Map<string, string>): Finding[] {
  if (rivals.size === 0) return findings;
  const key = (f: Finding, file: string): string => `${f.check}|${file}|${f.server}|${f.evidence}`;
  const said = new Map<string, number>();
  for (const f of findings) said.set(key(f, f.file), Math.max(said.get(key(f, f.file)) ?? 0, SEVERITY_RANK[f.severity]));
  return findings.filter((f) => {
    const first = inFirst(f.file, rivals);
    return first === f.file || (said.get(key(f, first)) ?? 0) < SEVERITY_RANK[f.severity];
  });
}

/** What one packed chart may unpack to, the ones of a chart together, and all of them. */
const MAX_ARCHIVE = 64 * 1024 * 1024;
const MAX_ARCHIVES = 128 * 1024 * 1024;
const MAX_UNPACKED = 1024 * 1024 * 1024;

/** Files of a chart, within the same limits as all others, and those of the charts that are packed in it. */
function chartReader(base: string, exclude: string[], budget: { unpacked: number }): Reader {
  const allowed = (file: string): boolean => !excluded(toRelative(base, file), exclude) && !outside(base, file);
  const packed = new Map<string, { files: Map<string, Buffer>; folders: Map<string, Map<string, boolean>> }>();
  let left = MAX_ARCHIVES;
  const find = (file: string): { files: Map<string, Buffer>; folders: Map<string, Map<string, boolean>>; name: string } | undefined => {
    const mark = file.lastIndexOf(`.tgz!${path.sep}`);
    const at = mark < 0 ? file : file.slice(0, mark + 5);
    const archive = packed.get(at);
    return archive && { ...archive, name: file.slice(at.length + 1).split(path.sep).join("/") };
  };
  const bytes = (file: string, most: number): Buffer | undefined => {
    const inside = find(file);
    if (inside) {
      const data = excluded(toRelative(base, file), exclude) ? undefined : inside.files.get(inside.name);
      return data && data.length <= most ? data : undefined;
    }
    try {
      return isFile(file) && allowed(file) && fs.statSync(file).size <= most ? fs.readFileSync(file) : undefined;
    } catch {
      return undefined;
    }
  };
  return {
    relative: (file) => toRelative(base, file),
    excluded: (file) => excluded(toRelative(base, file), exclude),
    text: (file) => {
      const data = bytes(file, MAX_BYTES);
      return data && decode(data);
    },
    list: (dir) => {
      const inside = find(dir);
      if (inside) return [...(inside.folders.get(inside.name) ?? [])].sort(([a], [b]) => (a < b ? -1 : 1)).map(([name, isFolder]) => ({ name, isDirectory: () => isFolder }));
      try {
        return allowed(dir) ? fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1)) : [];
      } catch {
        return [];
      }
    },
    open: (file) => {
      const data = bytes(file, MAX_ARCHIVE);
      if (!data) return `could not be opened, or is larger than ${MAX_ARCHIVE / 1024 / 1024} MB`;
      const most = Math.min(MAX_ARCHIVE, left, budget.unpacked);
      if (most <= 0) return "more packed charts than are unpacked";
      const spent = (n: number): void => {
        left -= n;
        budget.unpacked -= n;
      };
      try {
        const files = readChartArchive(data, most, spent);
        const folders = new Map<string, Map<string, boolean>>();
        for (const name of files.keys()) {
          // Every folder on the way is known once, up to the first one that is known already.
          for (let at = name, isFolder = false; at !== "."; isFolder = true) {
            const parent = path.posix.dirname(at);
            const known = folders.get(parent);
            const here = known ?? new Map<string, boolean>();
            here.set(path.posix.basename(at), isFolder);
            if (known) break;
            folders.set(parent, here);
            at = parent;
          }
        }
        folders.set("", folders.get(".") ?? new Map());
        packed.set(`${file}!`, { files, folders });
        return undefined;
      } catch (e) {
        return e instanceof Error ? e.message : String(e);
      }
    }
  };
}

/** Says so when a path, with its links resolved, leaves the audited folder. */
function outside(base: string, file: string): string | undefined {
  let real = file;
  let root = base;
  try {
    root = fs.realpathSync(base);
    real = fs.realpathSync(file);
  } catch {
    root = base;
  }
  const rel = path.relative(root, real);
  return rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel) ? "is outside the audited folder" : undefined;
}

/** The same example is often repeated for every client and in every translation. */
function foldExamples(findings: Finding[], guides: Set<string>): Finding[] {
  const seen = new Map<string, { f: Finding; evidence: string; more: number }>();
  const out: Finding[] = [];
  const folder = (f: Finding): string => path.posix.dirname(f.file);
  const open = new Set(findings.filter((f) => guides.has(f.file) && f.check === "no-auth-exposed").map(folder));
  for (const f of findings) {
    // One published port without a token is one thing to fix, however often and in whatever form the guide shows it.
    const port = /^(?:no-auth-exposed|publish-all|bind-all)$/.test(f.check);
    if ((f.check === "publish-all" || f.check === "bind-all") && guides.has(f.file) && open.has(folder(f))) continue;
    const key = port ? `${f.check}|${folder(f)}` : `${f.check}|${f.server}|${f.evidence}`;
    const first = guides.has(f.file) ? seen.get(key) : undefined;
    if (first) {
      first.more++;
      // README.md speaks for its translations.
      if (f.evidence === first.evidence && f.file.length < first.f.file.length) Object.assign(first.f, { file: f.file, line: f.line, column: f.column, path: f.path });
      continue;
    }
    if (guides.has(f.file)) seen.set(key, { f, evidence: f.evidence, more: 0 });
    out.push(f);
  }
  for (const { f, more } of seen.values()) if (more > 0) f.evidence += ` (${more} more like it in the documentation)`;
  return out;
}

function toRelative(base: string, file: string): string {
  return path.relative(base, file).split(path.sep).join("/");
}

function excluded(rel: string, patterns: string[]): boolean {
  const parts = rel.split("/");
  return patterns.some((raw) => {
    const p = raw.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+$/, "");
    if (p === "") return false;
    if (p.includes("*")) {
      const re = new RegExp(`^${p.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*+/g, (m) => (m.length > 1 ? ".*" : "[^/]*"))}$`);
      return re.test(rel) || parts.some((x) => re.test(x));
    }
    return rel === p || rel.startsWith(`${p}/`) || (!p.includes("/") && parts.includes(p));
  });
}

/**
 * Links are followed only to files inside the target, so it cannot point the audit at anything else.
 * A link a client would follow and the audit does not is reported.
 */
function walk(root: string, exclude: string[], unread: SkippedFile[]): string[] {
  const out: string[] = [];
  const links: string[] = [];
  const visit = (dir: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (e) {
      unread.push({ file: toRelative(root, dir) || ".", reason: `folder could not be opened: ${(e as NodeJS.ErrnoException).code ?? "error"}` });
      return;
    }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
      const full = path.join(dir, e.name);
      const rel = toRelative(root, full);
      if (excluded(rel, exclude)) continue;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) visit(full);
      } else if (e.isFile() && isCandidate(e.name)) out.push(full);
      else if (e.isSymbolicLink() && (isCandidate(e.name) || CLIENT_DIR.test(e.name))) links.push(full);
    }
  };
  visit(root);
  const reached = new Set(out.map(realPath));
  for (const link of links) {
    const rel = toRelative(root, link);
    const name = path.basename(link);
    const matters = isTelling(name) || CLIENT_DIR.test(name) || CLIENT_DIR.test(path.basename(path.dirname(link)));
    const real = realPath(link);
    const problem = real === undefined ? "is not here" : outside(root, link);
    if (problem) {
      if (matters) unread.push({ file: rel, reason: `a link to something that ${problem}` });
      continue;
    }
    if (reached.has(real)) continue;
    reached.add(real);
    if (isFile(link)) {
      if (isCandidate(name)) out.push(link);
    } else if (CLIENT_DIR.test(name) && !root.startsWith(`${real as string}${path.sep}`) && real !== realPath(root)) {
      const before = out.length;
      visit(link);
      // What the walk already found under its real name is not read twice.
      for (const file of out.splice(before)) {
        const at = realPath(file);
        if (!reached.has(at)) out.push(file);
        reached.add(at);
      }
    }
  }
  return out;
}

function realPath(file: string): string | undefined {
  try {
    return fs.realpathSync(file);
  } catch {
    return undefined;
  }
}

/** A name that says what the file is, so leaving it out has to be mentioned. */
function isTelling(name: string): boolean {
  return MCP_NAME.test(name) || isComposeFile(name) || SMITHERY.test(name);
}

function isDockerfile(name: string): boolean {
  return /^(?:Dockerfile|Containerfile)(?:[.-][\w.-]+)?$|\.dockerfile$/i.test(name);
}

function isCandidate(name: string): boolean {
  return (/\.(?:json|jsonc|json5)$/i.test(name) && !SKIP_JSON.test(name)) || /\.ya?ml$/i.test(name) || /\.toml$/i.test(name) || isDockerfile(name) || /\.(?:mcpb|dxt)$/i.test(name) || isGuide(name) || isEnvFile(name);
}

/** What reading a file needs to know of the others, and adds to. */
interface Reading {
  single: boolean;
  projects: ProjectIndex;
  unread: SkippedFile[];
  refer: Refer;
  manifests: Manifests;
  charts: Set<string>;
  settings: EnvIndex;
  filled: Filled;
  sources: Sources;
}

function readStart(file: string, bytes: number): string {
  const data = Buffer.alloc(bytes);
  const fd = fs.openSync(file, "r");
  try {
    return decode(data.subarray(0, fs.readSync(fd, data, 0, bytes, 0)));
  } finally {
    fs.closeSync(fd);
  }
}

function readFile(job: Job, rel: string, on: Reading): ServerDecl[] {
  const { file } = job;
  const name = path.basename(file);
  if (/\.(?:mcpb|dxt)$/i.test(name)) return readPacked(file, rel, on.settings, on.unread);
  let text: string;
  let size = 0;
  try {
    ({ size } = fs.statSync(file));
    if (size > MAX_BYTES) {
      if (matters(job, rel, size, on)) on.unread.push({ file: rel, reason: TOO_LARGE });
      return [];
    }
    text = decode(fs.readFileSync(file));
  } catch (e) {
    // It was opened, and what is in it could not be told.
    if (size > MAX_BYTES && (e as NodeJS.ErrnoException).code === undefined) {
      on.unread.push({ file: rel, reason: TOO_LARGE });
      return [];
    }
    on.unread.push({ file: rel, reason: `could not be opened: ${(e as NodeJS.ErrnoException).code ?? "error"}` });
    return [];
  }
  return readText(job, rel, text, on);
}

/** Whether a file that is too large to be read in full is about MCP. Padding is a cheap way to be skipped. */
function matters(job: Job, rel: string, size: number, on: Reading): boolean {
  const { file } = job;
  const name = path.basename(file);
  if (on.single || MCP_NAME.test(name) || SMITHERY.test(name) || (size > MAX_PEEK_BYTES && isTelling(name))) return true;
  const peek = readStart(file, Math.min(size, MAX_PEEK_BYTES));
  if (isComposeFile(name) || job.compose || isDockerfile(name)) {
    if (/mcp/i.test(peek) || on.projects.isMcp(path.dirname(file))) return true;
  } else if (hints(STRONG_HINT, peek)) return true;
  else if (/\.ya?ml$/i.test(name) && !chartOf(file, on.charts)) {
    const holds = largeManifest(rel, peek, MAX_BYTES);
    if (holds === "server" || (size > MAX_PEEK_BYTES && KUBE_HINT.test(peek))) return true;
    if (holds === "around") on.manifests.at(path.dirname(file)).large.push(rel);
  }
  const small = size > MAX_PEEK_BYTES ? undefined : squeeze(name, peek, MAX_BYTES);
  if (small === undefined) return /\.ya?ml$/i.test(name) ? isLargeGoose(peek) : /\.jsonc?$|\.json5$/i.test(name) && isLargeToolsList(peek);
  // What it would add to is thrown away. Where not even the rest can be read, its words decided.
  const problems: SkippedFile[] = [];
  const servers = readText(job, rel, small, { ...on, unread: problems, refer: () => undefined, manifests: new Manifests(), settings: on.settings.fresh(), filled: new Map(), sources: new Map() });
  return servers.length > 0 || problems.length > 0;
}

function readText(job: Job, rel: string, text: string, { single, projects, unread, refer, manifests, charts, settings, filled, sources }: Reading): ServerDecl[] {
  const { file } = job;
  const name = path.basename(file);
  if (/\.mdx?$/i.test(name)) return readGuide(text, rel, projects.isMcp(path.dirname(file)));
  if (/\.toml$/i.test(name)) {
    if (!hints(/\b(?:mcp_servers|mcpServers)\b|^sandbox_mode\b/m, text)) return [];
    const parsed = parseToml(rel, text);
    return finish(parsed, rel, parsed.roots.flatMap((r) => extractServers(parsed.doc, r, name)), true, unread);
  }
  if (isDockerfile(name)) {
    if (!single && !projects.isMcp(path.dirname(file)) && !/(?:^|[^a-z])mcp(?:[^a-z]|$)/i.test(`${rel}\n${text}`)) return [];
    const s = extractDockerfile(makeDoc(rel, text));
    return [s];
  }
  if (/\.ya?ml$/i.test(name) || job.compose) {
    const compose = job.compose || isComposeFile(name);
    // A template is no YAML until it is filled in, and a chart's templates are read together with its values.
    let kube = !compose && !chartOf(file, charts) && KUBE_HINT.test(text) && /^apiVersion:/m.test(text);
    const template = kube && isTemplate(text);
    if (!compose && !kube && !SMITHERY.test(name) && !hints(YAML_HINT, text)) return [];
    const parsed = parseYaml(rel, text);
    if (compose) {
      const own = job.env ?? [path.join(path.dirname(file), ".env")];
      const envFiles = [...(job.project === undefined ? [] : [path.join(job.project, ".env")]), ...own];
      const known = settings.project(envFiles);
      const fill = new Interpolation((name) => {
        const from = known(name);
        return from && (from.setting.value ?? "");
      });
      sources.set(rel, (servers) => {
        if (servers.length > 0) settings.need(envFiles);
        fromProject(servers, rel, fill, known, settings.told);
      });
      parsed.roots = parsed.roots.map((r) => fill.tree(r));
      if (fill.used.size > 0) filled.set(rel, fill.used);
    }
    // Text such as `{{ $labels.pod }}` in an alert is no reason to skip the server below it.
    if (template && parsed.error) kube = false;
    if (kube) {
      const objects = kubeObjects(parsed.doc, parsed.roots).filter((o) => !template || !isTemplate(text.slice(o.node.offset, o.end)));
      if (objects.length > 0) append(manifests.at(path.dirname(file)).objects, objects);
    }
    const found = parsed.roots.flatMap((r) => {
      if (!compose && !(single && props(r).some((p) => p.key === "services"))) return extractServers(parsed.doc, r, name);
      const inProject = single || projects.isMcp(path.dirname(file));
      const servers = extractCompose(parsed.doc, r, inProject, job.service === undefined ? undefined : new Set([job.service]));
      for (const ref of composeRefs(r, servers)) refer(file, ref, servers.length > 0 || inProject || /mcp/i.test(text));
      return [...servers, ...(job.compose ? [] : extractServers(parsed.doc, r, name))];
    });
    return finish(parsed, rel, found, compose || kube ? /mcp/i.test(text) : found.length > 0 || /mcp|smithery/i.test(name) || isLost(parsed, text), unread);
  }
  if (!single && !hints(JSON_HINT, text) && !MCP_NAME.test(name) && name !== "package.json") return [];
  const parsed = parseJson(rel, text);
  const found = parsed.roots.flatMap((r) => [
    ...extractServers(parsed.doc, r, name),
    ...(name === "package.json" && (single || projects.isMcp(path.dirname(file))) ? extractScripts(parsed.doc, r) : [])
  ]);
  if (name === "manifest.json") settings.bundles.add(path.dirname(file), parsed, found);
  return finish(parsed, rel, found, found.length > 0 || single || /mcp|claude_desktop_config/i.test(name) || isLost(parsed, text), unread);
}

function parseShell(file: string, text: string, origin: Origin, inMcpProject: boolean): ParsedDoc {
  const doc = makeDoc(file, text, origin);
  return { doc, roots: shellServers(doc, inMcpProject), error: undefined };
}

/** An example with something left out is normal, so a broken one is read as far as it goes. */
function readGuide(text: string, rel: string, inMcpProject: boolean): ServerDecl[] {
  return examples(text).flatMap((x) => {
    const parsed = x.format === "shell" ? parseShell(rel, x.text, x.origin, inMcpProject) : { json: parseJson, yaml: parseYaml, toml: parseToml }[x.format](rel, x.text, x.origin);
    return parsed.roots
      .flatMap((r) => extractServers(parsed.doc, r, ""))
      .filter((s) => s.kind === "client-config")
      .map((s) => ({ ...s, envFiles: [], unseenSettings: s.envFiles.length > 0 ? "an env file" : s.unseenSettings, kind: "documentation" as const, example: x.warned ? ("warned" as const) : ("plain" as const) }));
  });
}

/** An env file on its own does not say how the server is started, only what it is told. */
function readEnvFile(file: string, rel: string, inMcpProject: boolean, env: EnvIndex, unread: SkippedFile[]): ServerDecl[] {
  const found = env.read(file);
  if (found === undefined) {
    if (inMcpProject) unread.push({ file: rel, reason: UNREADABLE });
    return [];
  }
  const bundle = isEnvTemplate(path.basename(file)) ? undefined : env.bundles.startedWith(file);
  if (bundle) return bundleEnv(rel, found, bundle, true);
  // Elsewhere `HOST` is about the program around it.
  const relevant = (x: Setting): boolean => inMcpProject || /(?:^|_)mcp(?:_|$)/.test(x.key);
  const about = found.set.filter(relevant);
  if (about.length === 0) return [];
  const s = newServer(path.basename(file), "env-file", about[0].loc);
  append(s.settings, about);
  append(s.shown, found.shown.filter(relevant));
  if (isEnvTemplate(path.basename(file))) s.example = "plain";
  setAside(s, "env-file", found.earlier.filter(relevant), found.set, s.example);
  return [s];
}

/**
 * A key that a Compose file takes from the .env beside it is in that .env. Each variable is followed once
 * for all servers of a file, and once more for the first one that others can reach, where a guessable one is worse.
 */
function fromProject(servers: ServerDecl[], rel: string, { asked, leads }: Interpolation, known: Project, told: Told): void {
  if (asked.size === 0) return;
  const seen = { open: new Set<string>(), closed: new Set<string>() };
  for (const s of servers) {
    const reach = exposure(s).scope === "any" ? "open" : "closed";
    const next: string[] = [];
    const follow = (names: string[] = []): void => {
      for (const n of names) {
        if (seen[reach].has(n)) continue;
        seen[reach].add(n);
        next.push(n);
      }
    };
    const written = [...s.settings, ...s.launch, ...s.args, ...s.aside.flatMap((a) => a.settings)].filter((x) => x.loc.file === rel);
    for (const at of new Set(written.map((x) => x.loc.path))) follow(asked.get(at));
    const byFile = new Map<Setting[], Setting[]>();
    for (let name = next.pop(); name !== undefined; name = next.pop()) {
      follow(leads.get(name));
      const from = known(name);
      if (!from || told[reach].has(from.setting)) continue;
      told[reach].add(from.setting);
      const same = byFile.get(from.beside);
      if (same) same.push(from.setting);
      else byFile.set(from.beside, [from.setting]);
    }
    for (const [beside, settings] of byFile) setAside(s, "env-file", settings, beside, undefined, true);
  }
}

/** Variables that were looked at already, for a server that others can reach and for one that they cannot. */
type Told = Record<"open" | "closed", Set<Setting>>;

/** A variable of a Compose project, and the file it is in. */
type Project = (name: string) => { setting: Setting; beside: Setting[] } | undefined;

/** Env files that servers are started with. */
class EnvIndex {
  readonly used = new Set<string>();
  /** Here, and named by a server, but not to be read. */
  readonly missed = new Set<string>();
  readonly told: Told = { open: new Set(), closed: new Set() };
  private readonly known = new Map<string, ReturnType<typeof readEnv> | undefined>();
  private readonly git = new Map<string, Buffer | undefined>();
  private readonly named = new Map<string, Map<string, Setting>>();
  readonly bundles: UnpackedBundles;
  private filled = 0;
  constructor(private readonly base: string, private readonly exclude: string[]) {
    this.bundles = new UnpackedBundles(base);
  }

  read(file: string): ReturnType<typeof readEnv> | undefined {
    if (!this.known.has(file)) this.known.set(file, this.load(file));
    return this.known.get(file);
  }

  private load(file: string): ReturnType<typeof readEnv> | undefined {
    let text: string;
    try {
      if (!isFile(file) || fs.statSync(file).size > MAX_BYTES) return undefined;
      text = decode(fs.readFileSync(file));
    } catch {
      return undefined;
    }
    const local = !isEnvTemplate(path.basename(file)) && staysLocal(file, this.git);
    const { set, earlier, shown } = readEnv(makeDoc(toRelative(this.base, file), text));
    return { set: set.map((x) => ({ ...x, local })), earlier: earlier.map((x) => ({ ...x, local })), shown };
  }

  fresh(): EnvIndex {
    return new EnvIndex(this.base, this.exclude);
  }

  leftOut(rel: string): boolean {
    return excluded(rel, this.exclude);
  }

  private here(files: string[]): string[] {
    return [...new Set(files)].filter((file) => isFile(file) && !outside(this.base, file) && !excluded(toRelative(this.base, file), this.exclude));
  }

  /** Compose reads them whether or not anything is filled in from them. */
  need(files: string[]): void {
    for (const file of this.here(files)) if (!this.read(file)) this.missed.add(file);
  }

  /** What the env files of a Compose project say, the first one that knows a name first. */
  project(envFiles: string[]): Project {
    const files = this.here(envFiles);
    return (name) => {
      for (const file of files) {
        if (!this.named.has(file)) this.named.set(file, new Map(this.read(file)?.set.map((x) => [x.name, x])));
        const setting = this.named.get(file)?.get(name);
        if (setting) return { setting, beside: this.read(file)?.set ?? [] };
      }
      return undefined;
    };
  }

  /** Adds what a server's env files say. What the server sets itself wins, and so does a later file. */
  fill(s: ServerDecl, from: string): void {
    const names = new Set(s.settings.filter((x) => x.origin === "env").map((x) => x.name));
    for (const ref of [...s.envFiles].reverse()) {
      const file = this.find(ref.value, path.dirname(from));
      const found = file && this.read(file);
      if (file && !found) this.missed.add(file);
      if (!file || !found || (this.filled += found.set.length + found.earlier.length + found.shown.length) > MAX_FILLED) {
        // Any command can name a file that is not here, so that alone makes nothing less severe.
        if (ref.fromCommand) s.missingEnvFile = ref.value;
        else if (s.unseenSettings !== CLIENT_SIGN_IN) s.unseenSettings = "an env file";
        continue;
      }
      this.used.add(file);
      const over: Setting[] = [];
      for (const x of found.set) (names.has(x.name) ? over : s.settings).push(x);
      setAside(s, "env-file", [...over, ...found.earlier], found.set, isEnvTemplate(path.basename(file)) ? "plain" : undefined);
      for (const x of found.set) names.add(x.name);
      append(s.shown, found.shown);
    }
  }

  private find(ref: string, dir: string): string | undefined {
    const workspace = CLIENT_DIR.test(path.basename(dir)) ? path.dirname(dir) : dir;
    const name = ref.replace(/^\$\{(?:workspaceFolder|workspaceRoot|PWD)\}|^\$PWD(?=\/)/, workspace);
    if (/[$%]/.test(name)) return undefined;
    return [workspace, dir].map((d) => path.resolve(d, name)).find((f) => isFile(f) && !outside(this.base, f) && !excluded(toRelative(this.base, f), this.exclude));
  }
}

/** How many env files of a bundle are read together with its manifest. */
const MAX_LOADED = 4;

function readPacked(file: string, rel: string, env: EnvIndex, unread: SkippedFile[]): ServerDecl[] {
  try {
    if (fs.statSync(file).size > MAX_BUNDLE_BYTES) throw new Error(`larger than ${MAX_BUNDLE_BYTES / 1024 / 1024} MB`);
    const bundle = readBundle(fs.readFileSync(file));
    const inner = `${rel}!/manifest.json`;
    const parsed = parseJson(inner, bundle.manifest);
    const servers = finish(parsed, inner, parsed.roots.flatMap((r) => extractServers(parsed.doc, r, "manifest.json")), true, unread);
    const { main, looked } = started(parsed, servers);
    const here = new Set(bundle.envFiles.map((f) => f.name));
    let loaded = 0;
    const packed = bundle.envFiles.flatMap((f) => {
      if (env.leftOut(`${rel}!/${f.name}`)) return [];
      if (f.text === undefined) {
        unread.push({ file: `${rel}!/${f.name}`, reason: `could not be read: ${f.problem ?? "unknown error"}` });
        return [];
      }
      if (looked.has(f.name) && ++loaded > MAX_LOADED) unread.push({ file: `${rel}!/${f.name}`, reason: "more env files than are read together with the manifest" });
      const inner = `${rel}!/${f.name}`;
      return bundleEnv(inner, readEnv(makeDoc(inner, f.text)), main, looked.has(f.name) && loaded <= MAX_LOADED);
    });
    for (const f of bundle.credentialFiles) {
      const at = `${rel}!/${f.name}`;
      if (env.leftOut(at)) continue;
      if (f.text === undefined) unread.push({ file: at, reason: `could not be read: ${f.problem ?? "unknown error"}` });
      else packed.push(...credentialFile(at, f.name, f.text, main?.name));
    }
    // They are here, so nothing has to be said about files that were not found.
    for (const s of servers) s.settings = s.settings.filter((x) => !namesEnvFile(x) || !here.has(inBundle(x.value as string)));
    return [...servers, ...packed];
  } catch (e) {
    unread.push({ file: rel, reason: `bundle could not be read: ${e instanceof Error ? e.message : String(e)}` });
    return [];
  }
}

/** How a bundle is started, and the env files its server gets to see that way. */
interface Started {
  main: ServerDecl | undefined;
  looked: Set<string>;
}

function started(manifest: ParsedDoc, servers: ServerDecl[]): Started {
  const main = servers.find((s) => s.kind === "bundle-manifest");
  const entry = manifest.roots.map((r) => str(get(get(r, "server"), "entry_point"))).find((x) => x !== undefined) ?? "";
  // `.env` is what a server looks for by itself, in the folder it is started in or beside its own code.
  const looked = new Set([".env", path.posix.join(path.posix.dirname(inBundle(entry)), ".env")]);
  for (const x of main?.settings ?? []) if (namesEnvFile(x)) looked.add(inBundle(x.value as string));
  return { main, looked };
}

function namesEnvFile(x: Setting): boolean {
  return x.origin === "arg" && /^env_file(?:_if_exists)?$/.test(x.key) && x.value !== undefined;
}

function inBundle(ref: string): string {
  return path.posix.normalize(ref.replace(/\\/g, "/").replace(/^\$\{__dirname\}\/*/, ""));
}

/**
 * An env file that comes with a bundle. A credential in it counts wherever it is,
 * anything else only where the server looks, and only as far as the manifest does not set it.
 * It never makes a finding in the manifest go away, since the server may not read it.
 */
function bundleEnv(rel: string, { set, earlier, shown }: ReturnType<typeof readEnv>, main: ServerDecl | undefined, loaded: boolean): ServerDecl[] {
  if (set.length === 0) return [];
  const name = path.posix.basename(rel);
  const make = (settings: Setting[], secretsOnly: boolean): ServerDecl => ({
    ...newServer(main?.name ?? name, "env-file", { ...set[0].loc }),
    settings,
    packed: { file: rel, secretsOnly },
    aside: earlier.length > 0 ? [{ kind: "env-file", example: isEnvTemplate(name) ? "plain" : undefined, settings: earlier, beside: set, inUse: false }] : []
  });
  if (!loaded) return [{ ...make(set, true), example: isEnvTemplate(name) ? "plain" : undefined }];
  const names = new Set(main?.settings.filter((x) => x.origin === "env").map((x) => x.name));
  const free = set.filter((x) => !names.has(x.name));
  const together: ServerDecl = { ...make([...(main?.settings ?? []), ...free], false), command: main?.command, launch: main?.launch ?? [], args: main?.args ?? [], shown };
  return [...(free.length > 0 ? [together] : []), ...(free.length < set.length ? [make(set, true)] : [])];
}

/** A file that everyone gets who installs the bundle, and that no one but its author should have. */
function credentialFile(rel: string, inside: string, text: string, server: string | undefined): ServerDecl[] {
  const doc = makeDoc(rel, text);
  const name = path.posix.basename(rel);
  const settings = name === ".npmrc" ? npmCredentials(doc) : [];
  const forTests = /(?:^|\/)(?:__tests__|tests?|testdata|fixtures?|mocks?|examples?|samples?)\//i.test(inside);
  const keys = name === ".npmrc" ? [] : privateKeys(doc).map((k) => ({ ...k, forTests }));
  const loc = settings[0]?.loc ?? keys[0]?.loc;
  return loc ? [{ ...newServer(server ?? name, "credential-file", { ...loc }), settings, privateKeys: keys, packed: { file: rel, secretsOnly: true } }] : [];
}

/** Bundles that lie there unpacked, by folder. */
class UnpackedBundles {
  private readonly known = new Map<string, Started & { left: number }>();
  constructor(private readonly base: string) {}

  add(dir: string, manifest: ParsedDoc, servers: ServerDecl[]): void {
    const found = started(manifest, servers);
    if (found.main && !this.isSource(dir)) this.known.set(dir, { ...found, left: MAX_LOADED });
  }

  all(): [string, ServerDecl][] {
    return [...this.known].flatMap(([dir, { main }]) => (main ? [[dir, main] as [string, ServerDecl]] : []));
  }

  /** How the server is started that looks at this env file. */
  startedWith(file: string): ServerDecl | undefined {
    for (let dir = path.dirname(file); ; dir = path.dirname(dir)) {
      const bundle = this.known.get(dir);
      if (bundle) return bundle.looked.has(path.relative(dir, file).split(path.sep).join("/")) && bundle.left-- > 0 ? bundle.main : undefined;
      if (dir === this.base || path.dirname(dir) === dir) return undefined;
    }
  }

  /** Where the server is written, or has other ways to start it, the manifest does not say it all. */
  private isSource(dir: string): boolean {
    const names = (at: string): string[] => {
      try {
        return fs.readdirSync(at);
      } catch {
        return [];
      }
    };
    if (names(dir).some((n) => isDockerfile(n) || isComposeFile(n))) return true;
    for (let at = dir; ; at = path.dirname(at)) {
      if (names(at).includes(".git")) return true;
      if (at === this.base || path.dirname(at) === at) return false;
    }
  }
}

/** Nothing at all could be read, and the words in it say that there is a server. */
function isLost(parsed: ParsedDoc, text: string): boolean {
  return parsed.error !== undefined && parsed.roots.length === 0 && (hints(STRONG_HINT, text) || isLargeGoose(text) || isLargeToolsList(text));
}

/** A broken file is reported, and what could be recovered from it is still audited. */
function finish(parsed: ParsedDoc, rel: string, found: ServerDecl[], relevant: boolean, unread: SkippedFile[]): ServerDecl[] {
  if (parsed.error && relevant) unread.push({ file: rel, reason: parsed.error });
  return found;
}

/** Whether a folder belongs to a package that is an MCP server. */
class ProjectIndex {
  private readonly known = new Map<string, boolean>();
  constructor(private readonly base: string) {}

  isMcp(dir: string): boolean {
    const cached = this.known.get(dir);
    if (cached !== undefined) return cached;
    const here = this.look(dir);
    const parent = path.dirname(dir);
    const result = here ?? (dir === this.base || parent === dir ? false : this.isMcp(parent));
    this.known.set(dir, result);
    return result;
  }

  /** Undefined when the folder has no package file of its own. */
  private look(dir: string): boolean | undefined {
    const read = (name: string): string | undefined => {
      try {
        const f = path.join(dir, name);
        const st = fs.lstatSync(f);
        if (!st.isFile() || st.size > MAX_PEEK_BYTES) return undefined;
        const text = decode(fs.readFileSync(f));
        return st.size <= MAX_BYTES ? text : squeeze(name, text, MAX_BYTES);
      } catch {
        return undefined;
      }
    };
    if (read("server.json")?.includes("modelcontextprotocol") || /"(?:manifest_version|dxt_version)"[\s\S]*"mcp_config"/.test(read("manifest.json") ?? "") || read("smithery.yaml") !== undefined) return true;
    const pkg = read("package.json");
    const py = [read("pyproject.toml"), read("requirements.txt"), read("setup.py")].filter((x) => x !== undefined).join("\n");
    const go = read("go.mod");
    if (pkg === undefined && py === "" && go === undefined) return undefined;
    return (
      (pkg !== undefined && /"(?:@modelcontextprotocol\/sdk|@modelcontextprotocol\/server|fastmcp|mcp-framework|mcp-handler|mcpName)"\s*:/.test(pkg)) ||
      /(?:^|["'\s])(?:fastmcp|mcp)(?:\[[\w,]+\])?\s*(?:[<>=~!]=?|["'\n]|$)/m.test(py) ||
      (go !== undefined && /mark3labs\/mcp-go|modelcontextprotocol\/go-sdk|metoro-io\/mcp-golang/.test(go))
    );
  }
}
